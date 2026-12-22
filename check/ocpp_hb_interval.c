/*
 * Tests of rule 232's instructed-vs-observed Heartbeat interval logic (run by
 * check/ocpp_hb_interval.sh).
 *
 * The embedded C of rules/properties_all/232.ocpp_heartbeat_interval_deviation.xml
 * is extracted to RULE_C and included here, and its on_load() /
 * em_ocpp_hb_interval() are exercised directly:
 *  1. on_load defaults and overrides: MMT_SEC_OCPP_HB_DEV_TOLERANCE (0.2),
 *     MMT_SEC_OCPP_HB_DEV_CONSECUTIVE (3) and rule 230's
 *     MMT_SEC_OCPP_HEARTBEAT_LIMIT (10) / _WINDOW_S (10); invalid values keep
 *     the defaults;
 *  2. a BootNotification CALLRESULT (CS -> CP) instructs the interval of the
 *     connection, the same session the CP -> CS Heartbeat CALLs land in;
 *  3. Heartbeats at the instructed interval with jitter never alert;
 *  4. persistently too-slow Heartbeats alert once per deviation episode, and a
 *     compliant Heartbeat re-arms the rule;
 *  5. an accepted ChangeConfiguration updates the interval, a rejected one and
 *     an answer with another unique_id leave it unchanged;
 *  6. Heartbeats with no instructed interval stay silent (fail open);
 *  7. flood-rate Heartbeats stay silent - rule 230's domain;
 *  8. malformed payloads stay silent without crashing;
 *  9. two connections keep independent state;
 * 10. persistently too-fast Heartbeats alert once per episode, with the
 *     tolerance boundaries of both directions;
 * 11. rule 230's flood floor (window / limit) and mirrored per-window count:
 *     floods stay silent, pairs of Heartbeats do not hide a fast rate;
 * 12. each direction has its own episode, ended by the other one;
 * 13. a learned interval that differs starts over; the same value does not;
 * 14. a too-fast alert waits until its streak has lasted a window, and floods
 *     with pauses (small bursts just over rule 230's limit) stay silent.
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

#define SEC 1000000LL

/* a CP1 -> CS Heartbeat CALL at `us` microseconds */
static int beat_us( long long us ){
	struct timeval tv;
	tv.tv_sec  = us / SEC;
	tv.tv_usec = us % SEC;
	return em_ocpp_hb_interval( (const char *) cp1_ip, (const char *) cs_ip, CP1_PORT, CS_PORT,
	                            &tv, 2, "Heartbeat", "hb", NULL );
}

static long long clock_us; /* time of the last Heartbeat of start() / beats() */

/* n Heartbeats, each period_us after the previous one; returns the alerts */
static int beats( int n, long long period_us ){
	int alerts = 0;
	while( n-- > 0 ){
		clock_us += period_us;
		alerts += beat_us( clock_us );
	}
	return alerts;
}

/* a too-fast delta a window of 10 s later: it alerts, with CONSECUTIVE = 1,
   only when an earlier delta of the same streak was counted */
static int settle(){ return beats( 1, 10 * SEC ); }

/* the too-fast streak of connection 1 */
static int streak(){ return find_slot( CP1_PORT )->fast_streak; }

static void reset_state();

/* bursts of `size` Heartbeats 10 ms apart, one every period_us, for 2 minutes,
   against an instructed 60 s; before the first burst: nothing (history 0),
   Heartbeats at the instructed interval (1), the same then a 600 s pause (2),
   or one Heartbeat `lead_us` before (3). Returns the too-fast alerts. */
static int bursts( int size, long long period_us, const char *cons,
                   int history, long long lead_us, long long phase_us ){
	long long first = 3000 * SEC + phase_us, at;
	int alerts = 0, i;

	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", cons, 1 );
	on_load();
	boot( cp1_ip, CP1_PORT, 1000, 60, "b" );
	if( history == 1 || history == 2 )
		for( i = 4; i >= 1; i-- )
			beat_us( first - i * 60 * SEC - (history == 2 ? 600 * SEC : 0) );
	if( history == 3 )
		beat_us( first - lead_us );
	for( at = 0; at < 120 * SEC; at += period_us )
		for( i = 0; i < size; i++ )
			/* a too-slow alert after the pause is not counted */
			if( beat_us( first + at + i * 10000 ) && find_slot( CP1_PORT )->fast_reported )
				alerts ++;
	return alerts;
}

/* bursts() over every history and several phases */
static int bursts_all( int size, long long period_us, const char *cons ){
	long long lead, phase;
	int alerts = 0, history;
	for( phase = 0; phase < SEC; phase += SEC / 10 ){
		for( history = 0; history < 3; history++ )
			alerts += bursts( size, period_us, cons, history, 0, phase );
		for( lead = SEC / 2; lead < 48 * SEC; lead += SEC / 2 )
			alerts += bursts( size, period_us, cons, 3, lead, phase );
	}
	return alerts;
}

/* loads the settings, instructs `interval` on connection 1 and sends the first
   Heartbeat, against which the next one is measured */
static void start( uint32_t interval ){
	on_load();
	boot( cp1_ip, CP1_PORT, 1000, interval, "b" );
	clock_us = 2000 * SEC;
	beat_us( clock_us );
}

/* an accepted ChangeConfiguration of HeartbeatInterval on connection 1 */
static int change( const char *value ){
	char json[64];
	snprintf( json, sizeof( json ), "{\"key\":\"HeartbeatInterval\",\"value\":\"%s\"}", value );
	return send_json( cp1_ip, CP1_PORT, 1, 2000, 2, "ChangeConfiguration", "cc", json )
	     + send_json( cp1_ip, CP1_PORT, 0, 2000, 3, "ChangeConfiguration", "cc",
	                  "{\"status\":\"Accepted\"}" );
}

static void reset_state(){
	memset( ocpp_hbi_table, 0, sizeof( ocpp_hbi_table ) );
	ocpp_hbi_tolerance   = 0.2;
	ocpp_hbi_consecutive = 3;
	ocpp_hbi_limit       = 10;
	ocpp_hbi_window_s    = 10;
	unsetenv( "MMT_SEC_OCPP_HB_DEV_TOLERANCE" );
	unsetenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE" );
	unsetenv( "MMT_SEC_OCPP_HEARTBEAT_LIMIT" );
	unsetenv( "MMT_SEC_OCPP_HEARTBEAT_WINDOW_S" );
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

	/* 1b. rule 230's settings, read as rule 230 reads them */
	reset_state();
	on_load();
	check( "flood settings default to 10 Heartbeats in 10 s",
	       ocpp_hbi_limit == 10 && ocpp_hbi_window_s == 10 );
	setenv( "MMT_SEC_OCPP_HEARTBEAT_LIMIT", "abc", 1 );
	setenv( "MMT_SEC_OCPP_HEARTBEAT_WINDOW_S", "-5", 1 );
	on_load();
	setenv( "MMT_SEC_OCPP_HEARTBEAT_LIMIT", "0", 1 );
	setenv( "MMT_SEC_OCPP_HEARTBEAT_WINDOW_S", "0", 1 );
	on_load();
	check( "invalid flood settings keep the defaults",
	       ocpp_hbi_limit == 10 && ocpp_hbi_window_s == 10 );
	setenv( "MMT_SEC_OCPP_HEARTBEAT_LIMIT", "5", 1 );
	setenv( "MMT_SEC_OCPP_HEARTBEAT_WINDOW_S", "20", 1 );
	on_load();
	check( "valid flood settings apply", ocpp_hbi_limit == 5 && ocpp_hbi_window_s == 20 );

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

	/* 7. flood-rate Heartbeats (250 ms apart) stay silent - rule 230's domain */
	reset_state();
	start( 60 );
	check( "flood-rate Heartbeats stay silent", beats( 30, SEC / 4 ) == 0 );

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

	/* 10. jitter and tolerance boundaries, then a constant 2x too-fast rate */
	reset_state();
	start( 60 );
	alerts = 0;
	for( t = 0; t < 10; t++ )
		alerts += beats( 1, 50 * SEC ) + beats( 1, 70 * SEC );
	check( "jitter on both sides (50 s / 70 s against 60) stays silent", alerts == 0 );
	reset_state();
	start( 60 );
	check( "exactly interval * 0.8 (48 s) is compliant", beats( 5, 48 * SEC ) == 0 );
	check( "1 us under 48 s is too fast: 3rd consecutive alerts", beats( 3, 48 * SEC - 1 ) == 1 );
	reset_state();
	start( 60 );
	check( "too-slow boundary unchanged: 72 s compliant", beats( 5, 72 * SEC ) == 0 );
	check( "too-slow boundary unchanged: 73 s deviates", beats( 3, 73 * SEC ) == 1 );
	/* 10 * (1 - 0.7) is 3.0000000000000004 in binary floating point */
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_TOLERANCE", "0.7", 1 );
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 10 );
	check( "a delta exactly at the threshold is compliant despite rounding",
	       beats( 10, 3 * SEC ) == 0 && beats( 5, 3 * SEC - 1 ) == 1 );
	reset_state();
	start( 60 );
	check( "2x too fast: two consecutive stay silent", beats( 2, 30 * SEC ) == 0 );
	check( "2x too fast: 3rd consecutive alerts", beats( 1, 30 * SEC ) == 1 );
	check( "2x too fast: exactly one alert for the episode", beats( 20, 30 * SEC ) == 0 );
	check( "a compliant Heartbeat re-arms the too-fast direction",
	       beats( 1, 60 * SEC ) == 0 && beats( 3, 30 * SEC ) == 1 );

	/* 11. flood floor: window / limit, rule 230's settings */
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	check( "below the 1 s floor is silent", beats( 1, SEC - 1 ) + settle() == 0 );
	beats( 1, 60 * SEC );
	check( "at the 1 s floor is too fast", beats( 1, SEC ) + settle() == 1 );
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	setenv( "MMT_SEC_OCPP_HEARTBEAT_LIMIT", "5", 1 );
	setenv( "MMT_SEC_OCPP_HEARTBEAT_WINDOW_S", "20", 1 );
	start( 60 );
	check( "LIMIT=5 WINDOW=20: below the 4 s floor is silent",
	       beats( 1, 4 * SEC - 1 ) + beats( 1, 20 * SEC ) == 0 );
	beats( 1, 60 * SEC );
	check( "LIMIT=5 WINDOW=20: at the 4 s floor is too fast",
	       beats( 1, 4 * SEC ) + beats( 1, 20 * SEC ) == 1 );
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	setenv( "MMT_SEC_OCPP_HEARTBEAT_LIMIT", "3", 1 );
	start( 60 );
	alerts  = beats( 1, 3333333 ) + settle();
	beats( 1, 60 * SEC );
	check( "a floor of 10/3 s is rounded up, not down",
	       alerts == 0 && beats( 1, 3333334 ) + settle() == 1 );
	/* mirrored window: the 10th Heartbeat is not a flood, the 11th is */
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	check( "10th Heartbeat of the window, 5 s after the 9th: too fast",
	       beats( 8, SEC / 10 ) == 0 && beats( 1, 5 * SEC ) == 0 && streak() == 1
	       && settle() == 1 );
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	check( "11th Heartbeat of the window is a flood: not too fast",
	       beats( 9, SEC / 10 ) == 0 && beats( 1, 5 * SEC ) == 0 && streak() == 0 );
	check( "the window after a flooded one counts nothing",
	       beats( 1, 30 * SEC ) == 0 && streak() == 0 );
	check( "the one after it counts again",
	       beats( 1, 30 * SEC ) == 0 && streak() == 1 && beats( 1, 30 * SEC ) == 1 );
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	check( "steady flood stays silent even with 1 consecutive", beats( 60, SEC / 4 ) == 0 );
	reset_state();
	start( 60 );
	alerts = 0;
	for( t = 0; t < 6; t++ )
		alerts += beats( 1, 30 * SEC ) + beats( 19, SEC / 4 );
	check( "bursty flood (20 Heartbeats every 30 s) stays silent", alerts == 0 );
	/* a flood does not end a too-fast episode already reported */
	reset_state();
	start( 60 );
	alerts  = beats( 3, 30 * SEC );
	alerts += beats( 20, SEC / 4 );
	alerts += beats( 5, 30 * SEC );
	check( "a flood keeps the too-fast episode reported", alerts == 1 );
	/* pairs: the delta inside a pair neither counts nor resets */
	reset_state();
	start( 60 );
	alerts = 0;
	for( t = 0; t < 6; t++ )
		alerts += beats( 1, SEC / 10 ) + beats( 1, 30 * SEC - SEC / 10 );
	check( "pairs of Heartbeats every 30 s alert once", alerts == 1 );
	reset_state();
	start( 60 );
	alerts  = beats( 2, 120 * SEC );
	alerts += beats( 1, SEC / 10 );
	alerts += beats( 2, 120 * SEC );
	check( "a delta below the floor still ends a too-slow streak", alerts == 0 );
	alerts  = beats( 1, 120 * SEC );
	alerts += beats( 1, SEC / 10 );
	alerts += beats( 3, 120 * SEC );
	check( "a delta below the floor still ends a too-slow episode", alerts == 2 );

	/* 12. a deviation in one direction ends the other's streak and episode */
	reset_state();
	start( 60 );
	alerts  = beats( 2, 120 * SEC );
	alerts += beats( 1, 30 * SEC );
	alerts += beats( 2, 120 * SEC );
	check( "a too-fast delta restarts the too-slow count", alerts == 0 );
	reset_state();
	start( 60 );
	alerts  = beats( 2, 30 * SEC );
	alerts += beats( 1, 120 * SEC );
	alerts += beats( 2, 30 * SEC );
	check( "a too-slow delta restarts the too-fast count", alerts == 0 );
	reset_state();
	start( 60 );
	alerts  = beats( 3, 120 * SEC );
	alerts += beats( 3, 30 * SEC );
	alerts += beats( 3, 120 * SEC );
	alerts += beats( 3, 30 * SEC );
	check( "each change of direction is a new episode", alerts == 4 );
	reset_state();
	start( 60 );
	alerts  = beats( 2, 30 * SEC );
	alerts += beats( 1, 60 * SEC );
	alerts += beats( 2, 30 * SEC );
	check( "a compliant delta restarts the too-fast count", alerts == 0 );

	/* 13. a new interval starts over: accepted change then compliant is silent */
	{
		static const char *counts[] = { "3", "1" };
		uint32_t i;
		for( i = 0; i < 2; i++ ){
			reset_state();
			setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", counts[i], 1 );
			start( 60 );
			alerts  = beats( 2, 60 * SEC ) + change( "30" );
			/* 5 s after the previous Heartbeat: not measured */
			alerts += beats( 1, 5 * SEC ) + streak() + beats( 6, 30 * SEC );
			check( i ? "shorter interval then compliant: silent (1 consecutive)"
			         : "shorter interval then compliant: silent", alerts == 0 );
			check( i ? "the shorter interval is enforced (1 consecutive)"
			         : "the shorter interval is enforced", beats( 3, 10 * SEC ) == 1 );

			reset_state();
			setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", counts[i], 1 );
			start( 30 );
			alerts  = beats( 2, 30 * SEC ) + change( "60" );
			/* 100 s after the previous Heartbeat: not measured */
			alerts += beats( 1, 100 * SEC ) + beats( 6, 60 * SEC );
			check( i ? "longer interval then compliant: silent (1 consecutive)"
			         : "longer interval then compliant: silent", alerts == 0 );
		}
	}
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	alerts  = boot( cp1_ip, CP1_PORT, 2000, 30, "b2" );
	alerts += beats( 1, 5 * SEC ) + streak() + beats( 3, 30 * SEC );
	check( "another BootNotification interval starts over too", alerts == 0 );
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	on_load();
	alerts  = beat_us( 2000 * SEC );
	alerts += boot( cp1_ip, CP1_PORT, 2001, 60, "b" );
	alerts += beat_us( 2010 * SEC );
	check( "the first learned interval ignores the earlier Heartbeat",
	       alerts == 0 && streak() == 0 );
	reset_state();
	start( 60 );
	alerts  = beats( 2, 30 * SEC ) + change( "40" );
	alerts += beats( 1, 20 * SEC ) + beats( 2, 20 * SEC );
	check( "a new interval restarts the count", alerts == 0 );
	check( "the count then alerts on the 3rd deviation", beats( 1, 20 * SEC ) == 1 );
	alerts  = change( "100" );
	alerts += beats( 1, 30 * SEC ) + beats( 3, 30 * SEC );
	check( "a new interval ends a reported episode", alerts == 1 );
	reset_state();
	start( 60 );
	alerts  = beats( 2, 30 * SEC ) + change( "60" );
	alerts += beats( 1, 30 * SEC );
	check( "same value accepted again keeps the count and the last Heartbeat", alerts == 1 );
	alerts  = change( "60" );
	alerts += beats( 3, 30 * SEC );
	check( "same value accepted again keeps the episode reported", alerts == 0 );
	reset_state();
	start( 60 );
	alerts  = beats( 2, 30 * SEC ) + boot( cp1_ip, CP1_PORT, 2000, 60, "b2" );
	alerts += beats( 1, 30 * SEC );
	alerts += boot( cp1_ip, CP1_PORT, 2000, 60, "b3" ) + beats( 3, 30 * SEC );
	check( "same value from BootNotification changes nothing either", alerts == 1 );
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	alerts  = beats( 9, SEC / 10 ) + change( "45" );
	alerts += beats( 1, SEC / 10 ) + beats( 1, 5 * SEC );
	check( "a new interval keeps the flood window count", alerts == 0 && streak() == 0 );

	/* 14. a too-fast alert waits until the streak has lasted a window, counted
	   from the Heartbeat that closed its first too-fast delta */
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	check( "1 consecutive: the first too-fast delta does not alert yet",
	       beats( 1, 30 * SEC ) == 0 && streak() == 1 );
	check( "1 consecutive: a second one a window later does", beats( 1, 30 * SEC ) == 1 );
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	alerts  = beats( 1, 2 * SEC );
	alerts += beats( 1, 9 * SEC );
	check( "a streak of WINDOW - 1 s stays silent", alerts == 0 );
	check( "the same streak alerts once it has lasted WINDOW", beats( 1, SEC ) == 1 );
	reset_state();
	setenv( "MMT_SEC_OCPP_HB_DEV_CONSECUTIVE", "1", 1 );
	start( 60 );
	beats( 1, 600 * SEC ); /* too slow: its own alert */
	alerts  = beats( 1, 9 * SEC );
	alerts += beats( 1, 2 * SEC );
	check( "the pause before the first too-fast delta does not count", alerts == 0 );

	/* the mirrored window ends at window_start + WINDOW exactly: here the
	   second window, after a flooded one, starts at 2010 s */
	reset_state();
	start( 60 );
	beats( 10, SEC / 10 );     /* 11 Heartbeats from 2000 s: flooded */
	beat_us( 2010 * SEC );     /* opens the second window */
	beat_us( 2019 * SEC );
	check( "window_start + WINDOW - 1 s is still that window", streak() == 0 );
	beat_us( 2020 * SEC );
	check( "window_start + WINDOW s opens the next window", streak() == 1 );

	/* the limit also applies within a window of the start of the streak,
	   wherever the mirrored window started */
	reset_state();
	start( 60 );
	beats( 1, 5 * SEC );       /* 2005 s: the streak starts */
	beats( 1, 4 * SEC );
	beats( 8, SEC / 10 );      /* 11 Heartbeats of the mirrored window: flooded */
	beat_us( 2010 * SEC );     /* new mirrored window */
	check( "a flooded window keeps the next one from counting", streak() == 0 );
	reset_state();
	ocpp_hbi_limit = 4;        /* floor 2.5 s */
	on_load();
	boot( cp1_ip, CP1_PORT, 1000, 60, "b" );
	beat_us( 2000 * SEC );
	beat_us( 2008 * SEC );     /* the streak starts here, window from 2000 s */
	beat_us( 2011 * SEC );     /* window from 2011 s */
	beat_us( 2014 * SEC );
	beat_us( 2017 * SEC );
	check( "4 Heartbeats within a window of the streak start are counted", streak() == 4 );
	beat_us( 2017 * SEC + 1 );
	check( "the 5th is a flood, though the mirrored window holds 4", streak() == 0 );

	/* floods with pauses, just over rule 230's limit or far over it */
	check( "3 Heartbeats every 2.5 s: no too-fast alert", bursts_all( 3, 2500000, "3" ) == 0 );
	check( "4 Heartbeats every 4 s: no too-fast alert", bursts_all( 4, 4 * SEC, "3" ) == 0 );
	check( "5 Heartbeats every 4 s: no too-fast alert", bursts_all( 5, 4 * SEC, "3" ) == 0 );
	check( "15 Heartbeats every 30 s, 1 consecutive: no too-fast alert",
	       bursts_all( 15, 30 * SEC, "1" ) == 0 );
	check( "6 Heartbeats every 4.9 s: no too-fast alert", bursts_all( 6, 4900000, "1" ) == 0 );
	check( "2 Heartbeats every 1.2 s: no too-fast alert", bursts_all( 2, 1200000, "1" ) == 0 );
	check( "11 Heartbeats every 11 s: no too-fast alert", bursts_all( 11, 11 * SEC, "2" ) == 0 );
	check( "2 Heartbeats every 30 s stay a too-fast rate", bursts( 2, 30 * SEC, "3", 0, 0, 0 ) == 1 );

	if( fails ){
		printf( "  => %d check(s) FAILED\n", fails );
		return 1;
	}
	printf( "  => OK\n" );
	return 0;
}
