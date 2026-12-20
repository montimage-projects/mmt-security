/*
 * Tests of rule 232's instructed-vs-observed Heartbeat interval logic (run by
 * check/ocpp_hb_interval.sh).
 *
 * The embedded C of rules/properties_all/232.ocpp_heartbeat_interval_deviation.xml
 * is extracted to RULE_C and included here, and its on_load() /
 * em_ocpp_hb_interval() are exercised directly:
 *  1. on_load defaults and overrides: MMT_SEC_OCPP_HB_DEV_TOLERANCE (0.2) and
 *     MMT_SEC_OCPP_HB_DEV_CONSECUTIVE (3); invalid values keep the defaults;
 *  2. a BootNotification CALLRESULT (CS -> CP) instructs the interval of the
 *     connection, the same session the CP -> CS Heartbeat CALLs land in;
 *  3. Heartbeats at the instructed interval with jitter never alert;
 *  4. persistently too-slow Heartbeats alert once per deviation episode, and a
 *     compliant Heartbeat re-arms the rule;
 *  5. an accepted ChangeConfiguration updates the interval, a rejected one and
 *     an answer with another unique_id leave it unchanged;
 *  6. Heartbeats with no instructed interval stay silent (fail open);
 *  7. too-fast Heartbeats (a flood) stay silent - rule 230's domain;
 *  8. malformed payloads stay silent without crashing;
 *  9. two connections keep independent state.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include RULE_C

static int fails;

static void check( const char *what, int ok ){
	printf( "  %-72s %s\n", what, ok ? "ok" : "FAILED" );
	if( !ok )
		fails ++;
}

static const uint8_t cs_ip[4]  = { 10, 0, 0, 1 };
static const uint8_t cp1_ip[4] = { 10, 0, 0, 50 };
static const uint8_t cp2_ip[4] = { 10, 0, 0, 51 };
#define CS_PORT   9000
#define CP1_PORT 50000
#define CP2_PORT 50001

/* one OCPP message through the dispatcher: the charge point is cp_ip:cp_port,
   the central system cs_ip:CS_PORT; from_cs selects the direction; t is the
   packet time (whole seconds, as meta.utime's tv_sec); mt is message_type_id;
   plen/pbytes are the raw payload attribute (a uint32 length then the bytes,
   as the plugin's mmt_binary_var_data_t reaches the rule); pbytes == NULL
   means the payload attribute is absent */
static int send_msg( const uint8_t cp_ip[4], uint16_t cp_port, int from_cs, long t,
                     double mt, const char *action, const char *uid,
                     uint32_t plen, const void *pbytes ){
	struct timeval tv;
	static uint8_t payload[4 + 1024];
	const char *ip_src, *ip_dst;
	double p_src, p_dst;
	const char *p = NULL;

	if( from_cs ){
		ip_src = (const char *) cs_ip;  ip_dst = (const char *) cp_ip;
		p_src = CS_PORT;                p_dst = cp_port;
	}else{
		ip_src = (const char *) cp_ip;  ip_dst = (const char *) cs_ip;
		p_src = cp_port;                p_dst = CS_PORT;
	}
	if( pbytes != NULL ){
		uint32_t n = plen > 1024 ? 1024 : plen;
		memcpy( payload, &plen, sizeof( plen ) );
		memcpy( payload + 4, pbytes, n );
		p = (const char *) payload;
	}
	tv.tv_sec  = t;
	tv.tv_usec = 0;
	return em_ocpp_hb_interval( ip_src, ip_dst, p_src, p_dst, &tv, mt,
	                            action, uid, p );
}

static int send_json( const uint8_t cp_ip[4], uint16_t cp_port, int from_cs, long t,
                      double mt, const char *action, const char *uid, const char *json ){
	return send_msg( cp_ip, cp_port, from_cs, t, mt, action, uid,
	                 json != NULL ? (uint32_t) strlen( json ) : 0, json );
}

/* the CP's BootNotification CALL and the CS's answer instructing `interval` */
static int boot( const uint8_t cp_ip[4], uint16_t cp_port, long t, uint32_t interval,
                 const char *uid ){
	char json[128];
	int alerts;
	alerts  = send_json( cp_ip, cp_port, 0, t, 2, "BootNotification", uid,
	                     "{\"chargePointVendor\":\"Example\",\"chargePointModel\":\"AC22\"}" );
	snprintf( json, sizeof( json ),
	          "{\"status\":\"Accepted\",\"currentTime\":\"2023-11-14T22:13:21Z\",\"interval\":%u}",
	          interval );
	alerts += send_json( cp_ip, cp_port, 1, t + 1, 3, "BootNotification", uid, json );
	return alerts;
}

/* the used slot of the connection whose endpoints include `port`, or NULL */
static struct ocpp_hbi_slot *find_slot( uint16_t port ){
	uint32_t i;
	for( i = 0; i < OCPP_HBI_SLOTS; i++ ){
		struct ocpp_hbi_slot *c = &ocpp_hbi_table[i];
		if( c->used && (c->port_a == port || c->port_b == port) )
			return c;
	}
	return NULL;
}

static void reset_state(){
	memset( ocpp_hbi_table, 0, sizeof( ocpp_hbi_table ) );
	ocpp_hbi_tolerance   = 0.2;
	ocpp_hbi_consecutive = 3;
	unsetenv( "MMT_SEC_OCPP_HB_DEV_TOLERANCE" );
	unsetenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE" );
}

int main(){
	int alerts;
	struct ocpp_hbi_slot *s;
	static const uint8_t garbage[16] = { 0x00, 0xff, 'g', 'a', 'r', 'b', 'a', 'g', 'e', 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 };
	static uint8_t big[1024];
	long t;

	memset( big, 'A', sizeof( big ) );

	/* 1. on_load: defaults, invalid values keep them, valid overrides apply */
	reset_state();
	on_load();
	check( "defaults with no environment", ocpp_hbi_tolerance == 0.2 && ocpp_hbi_consecutive == 3 );
	setenv( "MMT_SEC_OCPP_HB_DEV_TOLERANCE", "abc", 1 );
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "-5", 1 );
	on_load();
	check( "non-numeric and negative values keep the defaults",
	       ocpp_hbi_tolerance == 0.2 && ocpp_hbi_consecutive == 3 );
	setenv( "MMT_SEC_OCPP_HB_DEV_TOLERANCE", "0", 1 );
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "0", 1 );
	on_load();
	check( "zero values keep the defaults",
	       ocpp_hbi_tolerance == 0.2 && ocpp_hbi_consecutive == 3 );
	setenv( "MMT_SEC_OCPP_HB_DEV_TOLERANCE", "2", 1 );
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "100", 1 );
	on_load();
	check( "out-of-range values keep the defaults",
	       ocpp_hbi_tolerance == 0.2 && ocpp_hbi_consecutive == 3 );
	setenv( "MMT_SEC_OCPP_HB_DEV_TOLERANCE", "0.5", 1 );
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "5", 1 );
	on_load();
	check( "valid overrides apply", ocpp_hbi_tolerance == 0.5 && ocpp_hbi_consecutive == 5 );

	/* 2. a BootNotification CALLRESULT (CS -> CP) instructs the interval of the
	   connection, in the same session the CP -> CS Heartbeats land in */
	reset_state();
	on_load();
	alerts = boot( cp1_ip, CP1_PORT, 1000, 60, "1-1" );
	s = find_slot( CP1_PORT );
	check( "BootNotification answer instructs 60, no alert",
	       alerts == 0 && s != NULL && s->instructed == 60 );

	/* 3. Heartbeats at the instructed interval with jitter never alert */
	alerts = 0;
	t = 2000;
	alerts += send_json( cp1_ip, CP1_PORT, 0, t, 2, "Heartbeat", "1-2", "{}" );
	{
		static const int deltas[] = { 65, 65, 65, 55, 65, 65, 65, 55, 65, 65, 65 };
		uint32_t i;
		for( i = 0; i < sizeof( deltas ) / sizeof( deltas[0] ); i++ ){
			char uid[16];
			t += deltas[i];
			snprintf( uid, sizeof( uid ), "1-%u", 3 + i );
			alerts += send_json( cp1_ip, CP1_PORT, 0, t, 2, "Heartbeat", uid, "{}" );
		}
	}
	check( "jitter-compliant Heartbeats (60 s +/- 5 s) never alert", alerts == 0 );

	/* 3b. the tolerance setting is applied: at 0.05 the threshold is 63 s,
	   so a 62 s delta is compliant and 65 s deltas deviate */
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_TOLERANCE", "0.05", 1 );
	on_load();
	alerts  = boot( cp1_ip, CP1_PORT, 100, 60, "3-1" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 200, 2, "Heartbeat", "3-2", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 262, 2, "Heartbeat", "3-3", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 327, 2, "Heartbeat", "3-4", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 392, 2, "Heartbeat", "3-5", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 457, 2, "Heartbeat", "3-6", "{}" );
	check( "tolerance override applies (62 s compliant, 65 s deviates at 0.05)", alerts == 1 );

	/* 4. persistently too-slow Heartbeats alert once per episode; a compliant
	   Heartbeat re-arms the rule */
	reset_state();
	on_load();
	alerts  = boot( cp1_ip, CP1_PORT, 3000, 60, "4-1" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 3100, 2, "Heartbeat", "4-2", "{}" );
	/* deltas of 120 s against the instructed 60 */
	alerts += send_json( cp1_ip, CP1_PORT, 0, 3220, 2, "Heartbeat", "4-3", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 3340, 2, "Heartbeat", "4-4", "{}" );
	check( "two consecutive too-slow Heartbeats stay silent", alerts == 0 );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 3460, 2, "Heartbeat", "4-5", "{}" );
	check( "3rd consecutive too-slow Heartbeat alerts once", alerts == 1 );
	/* the reported flag keeps the rule silent while the deviation persists,
	   even when the consecutive count is reached again */
	alerts += send_json( cp1_ip, CP1_PORT, 0, 3580, 2, "Heartbeat", "4-6", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 3700, 2, "Heartbeat", "4-7", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 3820, 2, "Heartbeat", "4-8", "{}" );
	check( "persisting deviation stays silent after the alert", alerts == 1 );
	/* a compliant Heartbeat resets the episode and re-arms the rule */
	alerts += send_json( cp1_ip, CP1_PORT, 0, 3880, 2, "Heartbeat", "4-9", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 4000, 2, "Heartbeat", "4-10", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 4120, 2, "Heartbeat", "4-11", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 4240, 2, "Heartbeat", "4-12", "{}" );
	check( "a compliant Heartbeat re-arms the rule (2nd episode alerts)", alerts == 2 );

	/* 5. ChangeConfiguration: accepted updates the interval, rejected and
	   mismatched answers leave it unchanged */
	reset_state();
	on_load();
	alerts  = boot( cp1_ip, CP1_PORT, 5000, 60, "5-1" );
	alerts += send_json( cp1_ip, CP1_PORT, 1, 5100, 2, "ChangeConfiguration", "5-2",
	                     "{\"key\":\"HeartbeatInterval\",\"value\":\"30\"}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 5101, 3, "ChangeConfiguration", "5-2",
	                     "{\"status\":\"Accepted\"}" );
	s = find_slot( CP1_PORT );
	check( "accepted ChangeConfiguration applies the new interval",
	       alerts == 0 && s != NULL && s->instructed == 30 );
	/* Heartbeats at the new interval are compliant */
	alerts += send_json( cp1_ip, CP1_PORT, 0, 5200, 2, "Heartbeat", "5-3", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 5230, 2, "Heartbeat", "5-4", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 5260, 2, "Heartbeat", "5-5", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 5290, 2, "Heartbeat", "5-6", "{}" );
	check( "Heartbeats at the new interval stay silent", alerts == 0 );
	/* a rejected change leaves the interval unchanged */
	alerts += send_json( cp1_ip, CP1_PORT, 1, 5300, 2, "ChangeConfiguration", "5-7",
	                     "{\"key\":\"HeartbeatInterval\",\"value\":\"45\"}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 5301, 3, "ChangeConfiguration", "5-7",
	                     "{\"status\":\"Rejected\"}" );
	check( "rejected ChangeConfiguration leaves the interval unchanged",
	       alerts == 0 && find_slot( CP1_PORT )->instructed == 30 );
	/* an answer whose unique_id does not match the pending CALL is ignored */
	alerts += send_json( cp1_ip, CP1_PORT, 1, 5310, 2, "ChangeConfiguration", "5-8",
	                     "{\"key\":\"HeartbeatInterval\",\"value\":\"45\"}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 5311, 3, "ChangeConfiguration", "5-99",
	                     "{\"status\":\"Accepted\"}" );
	check( "answer with another unique_id is ignored",
	       alerts == 0 && find_slot( CP1_PORT )->instructed == 30 );
	/* a ChangeConfiguration of another key never pends an interval change */
	alerts += send_json( cp1_ip, CP1_PORT, 1, 5320, 2, "ChangeConfiguration", "5-9",
	                     "{\"key\":\"MeterValuesSampledData\",\"value\":\"60\"}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 5321, 3, "ChangeConfiguration", "5-9",
	                     "{\"status\":\"Accepted\"}" );
	check( "ChangeConfiguration of another key is ignored",
	       alerts == 0 && find_slot( CP1_PORT )->instructed == 30 );

	/* 6. Heartbeats with no instructed interval stay silent (fail open) */
	reset_state();
	on_load();
	alerts  = send_json( cp1_ip, CP1_PORT, 0, 6000, 2, "Heartbeat", "6-1", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 6120, 2, "Heartbeat", "6-2", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 6240, 2, "Heartbeat", "6-3", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 6360, 2, "Heartbeat", "6-4", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 6480, 2, "Heartbeat", "6-5", "{}" );
	s = find_slot( CP1_PORT );
	check( "no BootNotification seen: silent, interval unknown",
	       alerts == 0 && s != NULL && s->instructed == 0 );

	/* 7. too-fast Heartbeats (a flood) stay silent - rule 230's domain */
	reset_state();
	on_load();
	alerts = boot( cp1_ip, CP1_PORT, 7000, 60, "7-1" );
	{
		uint32_t i;
		for( i = 0; i < 30; i++ ){
			char uid[16];
			snprintf( uid, sizeof( uid ), "7-%u", 2 + i );
			/* 250 ms apart: same or next whole second, always within tolerance */
			alerts += send_json( cp1_ip, CP1_PORT, 0, 7100 + i / 4, 2, "Heartbeat", uid, "{}" );
		}
	}
	check( "too-fast Heartbeats (flood shape) stay silent", alerts == 0 );

	/* 8. malformed payloads stay silent without crashing */
	reset_state();
	on_load();
	alerts  = boot( cp1_ip, CP1_PORT, 8000, 60, "8-1" );
	memcpy( big, "{\"interval\":99}", 15 );
	alerts += send_msg( cp1_ip, CP1_PORT, 0, 8100, 2, "Heartbeat", "8-2", 0, "" );
	/* an implausible length must be rejected before any parse: without the
	   check this BootNotification answer would instruct 99 */
	alerts += send_msg( cp1_ip, CP1_PORT, 1, 8101, 3, "BootNotification", "8-3", 2000, big );
	alerts += send_msg( cp1_ip, CP1_PORT, 1, 8102, 3, "BootNotification", "8-4", 16, garbage );
	alerts += send_json( cp1_ip, CP1_PORT, 1, 8103, 3, "BootNotification", "8-5",
	                     "{\"status\":\"Accepted\",\"interval\":" );
	alerts += send_json( cp1_ip, CP1_PORT, 1, 8104, 3, "BootNotification", "8-6",
	                     "{\"interval\":\"abc\"}" );
	alerts += send_json( cp1_ip, CP1_PORT, 1, 8105, 3, "BootNotification", "8-7", NULL );
	alerts += send_json( cp1_ip, CP1_PORT, 1, 8106, 2, "ChangeConfiguration", "8-8",
	                     "{\"key\":\"HeartbeatInterval\"}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 8107, 3, "ChangeConfiguration", "8-8", "{}" );
	s = find_slot( CP1_PORT );
	check( "malformed and absent payloads: silent, interval unchanged",
	       alerts == 0 && s != NULL && s->instructed == 60 );

	/* 9. two connections keep independent state */
	reset_state();
	on_load();
	alerts  = boot( cp1_ip, CP1_PORT, 9000, 60, "9-1" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 9100, 2, "Heartbeat", "9-2", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 9220, 2, "Heartbeat", "9-3", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 9340, 2, "Heartbeat", "9-4", "{}" );
	alerts += send_json( cp1_ip, CP1_PORT, 0, 9460, 2, "Heartbeat", "9-5", "{}" );
	check( "connection 1 deviates and alerts once", alerts == 1 );
	alerts  = send_json( cp2_ip, CP2_PORT, 0, 9100, 2, "Heartbeat", "9-6", "{}" );
	alerts += send_json( cp2_ip, CP2_PORT, 0, 9220, 2, "Heartbeat", "9-7", "{}" );
	alerts += send_json( cp2_ip, CP2_PORT, 0, 9340, 2, "Heartbeat", "9-8", "{}" );
	alerts += send_json( cp2_ip, CP2_PORT, 0, 9460, 2, "Heartbeat", "9-9", "{}" );
	check( "connection 2 (no BootNotification) stays silent and independent",
	       alerts == 0 && find_slot( CP2_PORT ) != NULL
	       && find_slot( CP2_PORT )->instructed == 0
	       && find_slot( CP1_PORT )->instructed == 60 );

	if( fails ){
		printf( "  => %d check(s) FAILED\n", fails );
		return 1;
	}
	printf( "  => OK\n" );
	return 0;
}
