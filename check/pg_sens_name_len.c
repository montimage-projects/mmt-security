/*
 * Tests of rule 256's configured and parsed table-name length limits (run by
 * check/pg_sens_name_len.sh).
 *
 * The embedded C of rules/properties_all/256.postgresql_sensitive_table_write.xml
 * is extracted to RULE_C and included here, and its on_load() /
 * em_pg_sens_write_query() are exercised directly:
 *  1. regression for the truncation false positive: a configured three-part
 *     name of three 63-byte components is over the documented limits (a
 *     normalized component at most 63 bytes, at most 8 components, a dotted
 *     normalized name at most 127 bytes): it must warn once and be ignored,
 *     and a write to its two-part 127-byte prefix must NOT match;
 *  2. over-long parsed names fail closed: a write to a63.b63.c against a
 *     configured a63.b63 (exactly 127 bytes) must not match on the
 *     truncated prefix, and a 70-byte configured component warns;
 *  3. exact component-wise matching: qualified entries need equal component
 *     counts and components, an unqualified entry still matches the final
 *     component of a parsed qualified name;
 *  4. quoted parts keep case (and bytes, incl. non-ASCII), unquoted parts
 *     fold case; malformed configured entries stay silently ignored.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

static int warns;
#define mmt_warn( ... ) ( warns++, fprintf( stderr, __VA_ARGS__ ), fputc( '\n', stderr ) )
#define mmt_info( ... ) ( fprintf( stderr, __VA_ARGS__ ), fputc( '\n', stderr ) )

#include RULE_C

static int fails;

/* loads one MMT_SEC_PG_SENSITIVE_TABLES value, then runs one query text
   through em_pg_sens_write_query; returns the match verdict and leaves the
   load-time warning count in *nw */
static int verdict( const char *tables, const char *sql, int *nw ){
	setenv( "MMT_SEC_PG_SENSITIVE_TABLES", tables, 1 );
	unsetenv( "MMT_SEC_PG_WRITER_ALLOWLIST" );
	warns = 0;
	on_load();
	*nw = warns;
	return em_pg_sens_write_query( (const uint8_t *) sql, (uint32_t) strlen( sql ) );
}

static void expect( const char *what, const char *tables, const char *sql,
                    int want_match, int want_warns ){
	int nw;
	int got = verdict( tables, sql, &nw );
	printf( "  %-72s match=%d warns=%d\n", what, got, nw );
	if( got != want_match )
		fails++, printf( "    => FAILED: expected match=%d\n", want_match );
	if( want_warns >= 0 && nw != want_warns )
		fails++, printf( "    => FAILED: expected %d warning(s)\n", want_warns );
}

int main(){
	char a64[65], b64[65], c64[65], d64[65], e64[65], f64[65];
	char cfg3[64 * 3 + 2 + 1], cfg2[64 + 64], q2[200], q3[260], over70[80];

	memset( a64, 'a', 64 ); a64[63] = '\0'; /* 63 bytes */
	memset( b64, 'b', 64 ); b64[63] = '\0';
	memset( c64, 'c', 64 ); c64[63] = '\0';
	memset( d64, 'd', 64 ); d64[63] = '\0';
	memset( e64, 'e', 64 ); e64[63] = '\0';
	memset( f64, 'f', 64 ); f64[63] = '\0';

	/* 1. regression: configured a63.b63.c63 (191 bytes normalized) is over
	   the 127-byte total: warned and ignored, and a write to the a63.b63
	   prefix it used to truncate into must not match */
	snprintf( cfg3, sizeof( cfg3 ), "%s.%s.%s", a64, b64, c64 );
	snprintf( q2, sizeof( q2 ), "INSERT INTO %s.%s (x) VALUES (1)", a64, b64 );
	expect( "configured 3x63 name + write to its 2-part 127-byte prefix",
	        cfg3, q2, 0, 1 );

	/* 2a. over-long parsed name fails closed: configured a63.b63 is exactly
	   127 bytes and valid, but a write to a63.b63.c must not match on the
	   truncated prefix (nor on anything else) */
	snprintf( cfg2, sizeof( cfg2 ), "%s.%s", a64, b64 );
	snprintf( q3, sizeof( q3 ), "DELETE FROM %s.%s.%s WHERE i = 1", a64, b64, c64 );
	expect( "configured 2x63 (127 bytes) + write to its 3-part extension",
	        cfg2, q3, 0, 0 );

	/* 2b. the same configured name still matches its exact self */
	snprintf( q2, sizeof( q2 ), "INSERT INTO %s.%s (x) VALUES (1)", a64, b64 );
	expect( "configured 2x63 exact write", cfg2, q2, 1, 0 );

	/* 2c. a 70-byte configured component is over 63: warned and ignored;
	   the write to that (different, longer) table must not match */
	snprintf( over70, sizeof( over70 ), "%s", "dddddddddddddddddddddddddddddddddddddd"
	        "dddddddddddddddddddddddddddddddddd" ); /* 70 'd' */
	expect( "configured 70-byte component", over70,
	        "UPDATE dddddddddddddddddddddddddddddddddddd"
	        "dddddddddddddddddddddddddddddddddd SET v = 1", 0, 1 );

	/* 2d. a write whose component is over 63 bytes must not match even a
	   configured prefix of it: configured d63 vs parsed d70 (the old code
	   truncated the parsed component to the same 63 bytes) */
	expect( "configured d63 + parsed d70 component", d64,
	        "UPDATE dddddddddddddddddddddddddddddddddddd"
	        "dddddddddddddddddddddddddddddddddd SET v = 1", 0, 0 );

	/* 3a. qualified configured entry requires equal component count and
	   equal components: prefix, suffix and extension do not match */
	expect( "configured public.app_users + qualified exact write",
	        "public.app_users",
	        "INSERT INTO public.app_users (x) VALUES (1)", 1, 0 );
	expect( "configured public.app_users + unqualified write",
	        "public.app_users",
	        "INSERT INTO app_users (x) VALUES (1)", 0, -1 );
	expect( "configured public.app_users + other schema",
	        "public.app_users",
	        "INSERT INTO other.app_users (x) VALUES (1)", 0, -1 );
	expect( "configured public.app_users + 3-part extension",
	        "public.app_users",
	        "INSERT INTO x.public.app_users (x) VALUES (1)", 0, -1 );

	/* 3b. unqualified configured entry still matches the final component
	   of a parsed qualified name */
	expect( "configured app_users + schema-qualified write",
	        "app_users",
	        "DELETE FROM public.app_users WHERE i = 1", 1, 0 );
	expect( "configured app_users + different final component",
	        "app_users",
	        "DELETE FROM public.app_users2 WHERE i = 1", 0, -1 );

	/* 3c. nine short components configured: over the 8-component limit */
	expect( "configured 9 components", "a.b.c.d.e.f.g.h.i",
	        "INSERT INTO a.b.c.d.e.f.g.h.i (x) VALUES (1)", 0, 1 );
	expect( "configured 8 components", "a.b.c.d.e.f.g.h",
	        "INSERT INTO a.b.c.d.e.f.g.h (x) VALUES (1)", 1, 0 );

	/* 4a. quoted parts keep case; unquoted parts fold case */
	expect( "configured \"MyTab\" + quoted write", "\"MyTab\"",
	        "INSERT INTO \"MyTab\" (x) VALUES (1)", 1, 0 );
	expect( "configured \"MyTab\" + unquoted lowercased write", "\"MyTab\"",
	        "INSERT INTO mytab (x) VALUES (1)", 0, -1 );
	expect( "configured mytab + upper-case unquoted write", "mytab",
	        "INSERT INTO MYTAB (x) VALUES (1)", 1, -1 );

	/* 4b. non-ASCII quoted component survives verbatim */
	expect( "configured \"t\303\251\" + same quoted write", "\"t\303\251\"",
	        "INSERT INTO \"t\303\251\" (x) VALUES (1)", 1, 0 );

	/* 4c. malformed configured entries stay silently ignored */
	expect( "configured malformed entry", "not a table!!",
	        "INSERT INTO app_users (x) VALUES (1)", 0, 0 );

	(void) e64; (void) f64;
	if( fails ){
		printf( "  => %d check(s) FAILED\n", fails );
		return 1;
	}
	printf( "  => OK\n" );
	return 0;
}
