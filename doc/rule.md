# 1. Sample rules

There are sample rules in [../rules/](../rules/)

## 1.1 Delay and counter values

The attributes `delay_min`, `delay_max`, `counter_min` and `counter_max` of a `<property>` or an `<operator>` take a non-negative integer, optionally followed by one sign:

- `N`: the bound is inclusive, e.g., `delay_max="10"`;
- `N+`: the bound is strict from below, e.g., `delay_min="0+"` means strictly after the first event;
- `N-`: the bound is strict from above, e.g., `delay_max="10-"` means strictly less than 10 units.

`delay_units` gives the unit of `delay_min` and `delay_max`: `Y`, `M`, `D`, `h`, `m`, `s` (default), `ms` or `mms` (microseconds).

`compile_rule` rejects any other value, e.g., `"0++"`, `"1s"`, `"0.5"` or a negative number, with an error that names the attribute, and exits with a non-zero code.


# 2. Embedded functions

Embedded functions are functions that allow implementing calculations 
that are too complicated to define using only classical operators on fields in the Boolean expressions of security rules. 
One can either use existing embedded functions or implement a new function. 
In both cases, they can be used in the Boolean expressions by using the syntax:

  `#<name_of_function>(<list of parameters>)`

For example:

  `(#em_is_search_engine( http.user_agent ) == true)`
   
where `http` is the protocol name and `user_agent` is the attribute name (i.e., packet meta-data).

**To avoid any confusion**, a new embedded function name should start by a prefix `em_`.

## 2.1. Special terms

1. `true` will be replaced by the number 1. For example 

  `#em_check( tcp.src_port ) == true`

2. `false` will be replaced by the number 0. For example 

  `#em_check( tcp.src_port ) == false`


## 2.2 Implement a new embedded function
In each rule file, there exists a section allowing user to add an embedded function.

```xml
<embedded_functions><![CDATA[
//code C
static inline bool em_check( double port ){
   if( port == 80 || port == 8080 )
      return true;
   return false;
}
]]></embedded_functions>
```

In side this tag, one can also implement 2 other functions as the followings:

1. `void on_load(){ ... }` being called when the rules inside the xml file being loaded into MMT-Security

2. `void on_unload(){ ... }` being called when exiting MMT-Security


## 2.3 Pre-installed embedded functions

In boolean expressions of rules, one can use one or many embedded functions

1. `is_exist( proto.att )`  checks whether an event has an attribute of a protocol, e.g., `is_exist( http.method )` will return `true` if the current event contains protocol `HTTP` and attribute method has a non-null value, otherwise it will return `false`.

	Normally MMT has a filter that allow an event in a rule to be verified only if any proto.att used in its boolean expression contains value. If one of them has not, the rule will not be verified. This allows to reduce number of verification of boolean expression, thus increases the performance.
	
	For example, given an event having the following boolean expression:
	
	`((ip.src != ip.dst) && (#em_check_URI(http.uri) == 1))`
	
	This event is verified only if `ip.src` and `ip.dst` and `http.uri` are not null, hence only HTTP packets are verified (it does not verify every IP packets).
	
	However, if one use the following expression, that is totally having the same meaning with the previous one:
	
	`((ip.src != ip.dst) && ((#is_exist(http.uri) == true ) && (#em_check_URI(http.uri) == 1)))`
	
	MMT need to verify the expression against any IP packet as `is_exist` tell MMT to exclude `http.uri` from its filter.
	

2. `is_empty( proto.att )`, e.g., `is_empty(http.uri)` checks whether the string value is empty, i.e., its length is zero.

3. `mmt_no_export( proto.att )` marks a `proto.att` internal to the rule, e.g., `#em_scan( #mmt_no_export(tcp.p_payload), tcp.payload_len )`. It is a compile_rule language mechanism, not a filter on values: the marked attribute stays in the rule-wide `proto_atts`, so the engine still resolves it per message and the guard reads it like any other argument - at the C level `mmt_no_export` is the identity. But the attribute is left out of the event's `proto_atts_events`, so (a) it is not serialized into the alert's attribute list - internal evidence such as a raw payload never reaches the alert trace - and (b) it is not mandatory for the event's presence mask: the event is verified even when the attribute is absent, and the guard receives NULL. Wrap an argument, not a whole expression: only the `proto.att` under the marker is hidden. An attribute that also appears unmarked in the same event, or in another event of the rule, is still exported there; marking is a statement about the attribute, so mark every occurrence that must stay out of the evidence. Because the marker removes the presence requirement, the called function must tolerate a NULL argument, exactly like an `is_exist`-guarded one.

4. User can use any standard C functions as embedded function, e.g., `(#strstr( http.user_agent, 'robot') != 0)` to check if `http.user_agent` contains a sub-string `"robot"`.

   Please note that, before using a C function the library containing that embedded functions need to be included.
   The following libraries have been pre-included:
   
```C
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "mmt_lib.h"
#include "pre_embedded_functions.h"
```

   Thus when using a function that does not defined inside these libraries, one need to include its library. For example:
   
```xml
<embedded_functions><![CDATA[
#include <math.h>

static inline bool function em_check( double port ){
    double x = sqrt( port );
    ...
}
]]></embedded_functions>
```
   
# 3. Reactive functions
   
Reactive functions allow user perform some action when a rule is satisfied.
The functions will be called each time their rules are satisfied. 
When a security and attack rules are satisfied, they will give `not_respected` and `detected` verdicts respectively.

To implement and use a reactive function, one need:

- implement a C function inside `embedded_functions` tag. The function name should be prefixed by `em_` to avoid any confusion with the ones existing in MMT.

  The function has the following format:

```C
typedef void (*mmt_rule_satisfied_callback)(
		const rule_t *rule,		          //rule being validated
		int verdict,                     //DETECTED, NOT_RESPECTED
		uint64_t timestamp,              //moment (by time) the rule is validated
		uint64_t counter,                //moment (by order of message) the rule is validated
		const mmt_array_t * const trace  //historic of messages that validates the rule
);
```
   
- put the function name in attribute `if_satisfied` of the rule you want to react. For example: `if_satisfied="em_print_out"`


```xml
<beginning>
<embedded_functions><![CDATA[
static void em_print_out(
      const rule_info_t *rule, int verdict, uint64_t timestamp, 
      uint64_t counter, const mmt_array_t * const trace ){
   const char* trace_str = mmt_convert_execution_trace_to_json_string( trace, rule );
   printf( "detect rule %d\n%s\n", rule->id, trace_str );
   //you can call a system command, for example:
   //char command[1001];
   //snprintf( command, 1000, "echo rule %d is validated by %s", rule->id, trace_str );
   //system( command );
}
]]></embedded_functions>

<!-- Property 10: HTTP using a port different from 80 and 8080.-->
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="10" type_property="EVASION" 
    description="HTTP using a port different from 80 and 8080." if_satisfied="em_print_out">
    <event value="COMPUTE" event_id="1" 
        description="HTTP packet using a port different from 80 and 8080"
           boolean_expression="((http.method != '')&amp;&amp;((tcp.dest_port != 80)&amp;&amp;(tcp.dest_port != 8080)))"/>
    <event value="COMPUTE" event_id="2" 
           description="HTTP packet"
           boolean_expression="(ip.src != ip.dst)"/>
</property>
</beginning>
```

# 4. Compile rules

MMT-Security rules are specified in plain text following a XML format.
These rules need to be encoded in a suitable format, that is a dynamic C library, before being able to use by MMT-Security.

The compiled rules must put in either `./rules` or `/opt/mmt/security/rules`.
The former has higher priority and only one of them will be taken into account by MMT-Security.
Specifically, if MMT-Security found `./rules` folder in the current folder executing, it will use the rules inside this folder and
it does not take into account the rules in `/opt/mmt/security/rules`.

## 4.1 Compile rules
MMT-Security provides a compiler to do the such of task. Its source code is in [`src/main_gen_plugin.c`](../src/main_gen_plugin.c) file.

- use `make compile_rule` to compile this program to get an executable program `compile_rule`

- use `compile_rule` to compile rules in a XML file. For example:

   `./compile_rule rules/1.so rules/1.ssh.xml`
   
   The program uses 3 parameters in form: `./compile_rule output_file property_file "[gcc parameters]"`

   where:

   - `output_file`: is the path of file containing the result that can be either a .c file or .so file.
   - `property_file`: is the path where the property file can be found.
   - `options`: 
      
      - `-c`: will generate only the C code. This option allows manually modifying the generated code before compiling it. 
       After generating the C code, the tool prints out the command that needs to be executed for compiling it.
       
       - gcc parameters: used to generate the C code, and compile it to obtain the .so file.
                      These parameters will be directly transmitted to the gcc compiler, for example, `"-I /tmp -lmath"`
       
Please note that, the compiled rules must be put in the directory `./rules` or `/opt/mmt/security/rules/`

## 4.2 Obtain information inside compiled rules 

To get some basic information about a compiled rule (such as, ID, description) MMT provides a tool:
[`src/main_plugin_info.c`](../src/main_plugin_info.c)

- use `make rule_info` to obtain its executable program
- use `./rule_info` to print information of all compiled rules in `./rules` or `/opt/mmt/security/rules/`

   By default, the tool will print out the information on all rules, for example:
   
```
./rule_info 
Found 37 rules.
1 - Rule id: 1
	- type            : attack
	- events_count    : 4
	- variables_count : 5
	- variables       : ip.dst (178.13), ip.src (178.12), tcp.dest_port (354.2), tcp.flags (354.6), tcp.src_port (354.1)
	- description     : Several attempts to connect via ssh (brute force attack). Source address is either infected machine or attacker (no spoofing is possible).
	- if_satisfied    : (nil)
	- version         : 1.1.5 (70a367f - 2017-6-8 12:42:25), dpi version 1.6.8.0 (b3e727b)
2 - Rule id: 10
	- type            : evasion
	- events_count    : 2
   ...
...
```

- The tool can also be used to inspect a specific compiled rule by giving the rule path as parameter, for example:

```
./rule_info /opt/mmt/security/rules/4.arp.so 
Found 1 rule.
1 - Rule id: 4
	- type            : attack
	- events_count    : 3
	- variables_count : 7
	- variables       : arp.ar_op (30.5), arp.ar_sha (30.6), arp.ar_sip (30.7), arp.ar_tip (30.9), ethernet.dst (99.2), ethernet.packet_count (99.4099), ethernet.src (99.3)
	- description     : IPv4 address conflict detection (RFC5227). Possible arp poisoning.
	- if_satisfied    : (nil)
	- version         : 1.1.5 (70a367f - 2017-6-8 12:42:28), dpi version 1.6.8.0 (b3e727b)
```
 
## 4.3 Build information of a compiled rule

Every `.so` built by `compile_rule` records the environment it was built in. A
deployment can therefore check that it fits the target system: the same rule
ABI, the same mmt-dpi ids, the plugins it needs, the glibc it needs. The
information is one JSON document, stored twice:

- returned by the exported function `const char *mmt_sec_get_rule_build_info(void)`.
  With `STATIC_LINK`, the name gets the rule's `RULE_SUFFIX`, like
  `mmt_sec_get_plugin_info`;
- in the ELF note section `.note.mmt.build` (owner `MMT`, type `0x4d4d5401`),
  readable without loading the `.so`.

```bash
./rule_info --build-info rules/13.datainSYN.so          # indented
./rule_info --build-info --json rules/13.datainSYN.so   # one line, for scripts
readelf -n rules/13.datainSYN.so                         # the note (hex dump)
readelf -p .note.mmt.build rules/13.datainSYN.so         # the note as text
./rule_info --abi                                        # the rule ABI of this mmt-security
```

`rule_info --build-info` reads the note, without loading the `.so`; it calls
the function only when the file has no note. A `.so` built before the build
info existed has neither: it still loads and runs as before. `rule_info
--build-info` then says so, and `--json` prints `null`. A file that is not an
ELF shared object of this architecture, or whose section table or notes are
malformed, is an error (exit code 1): the reader checks every offset and size,
since it is meant for `.so` files that are not trusted yet. The existing `rule_version_info_t`
(`mmt_sec_get_rule_version_info`, `version` in `rule_info_t`) is unchanged.

Example (rule 13, built in ubuntu:24.04 with mmt-dpi 1.10.3 installed):

```json
{
  "schema": 1,
  "rule_ids": [13],
  "xml": {"file": "13.datainSYN.xml", "sha256": "ee66f765...2225"},
  "rule_abi": {"hash": "sha256:4710cdd2...32f0", "plugin_version": "1.2.22"},
  "mmt_security": {"version": "1.2.22", "git": "0e2f9cb", "index": 1022200},
  "dpi": {
    "ids_from": "1.7.10 (fd93012d)", "ids_from_commit": "fd93012d",
    "installed": "1.10.3 (6a0afb46)", "installed_commit": "6a0afb46",
    "ids_match_installed": true,
    "ids_hash": "sha256:1f88c382...1979",
    "ids": [["ip", 178, "dst", 14, 8], ["ip", 178, "src", 13, 8],
            ["tcp", 354, "flags", 6, 1], ["tcp", 354, "payload_len", 27, 3]],
    "plugins": ["libmmt_tcpip.so"]
  },
  "build": {
    "compiler": "gcc 13.3.0", "target": "aarch64-linux-gnu",
    "cflags": "-O3 -fPIC -shared {source} -o {output} -I ./src/lib -I ./src/dpi -I/opt/mmt/security/include -I/opt/mmt/dpi/include",
    "glibc_min": "GLIBC_2.17", "os": "Ubuntu 24.04.5 LTS",
    "builder": null, "date": "2026-11-20T13:39:08Z"
  }
}
```

| field | meaning |
|---|---|
| `schema` | version of this layout (1). It is bumped when a field changes meaning. |
| `rule_ids` | ids of the rules in the `.so` |
| `xml.file`, `xml.sha256` | name of the rule XML, and the SHA-256 of its bytes |
| `rule_abi.hash` | `sha256:` of the layout (`sizeof`/`offsetof`) of the structures a rule shares with the engine: `rule_info_t`, `proto_attribute_t`, `rule_version_info_t`, `message_t`, `message_element_t`, `mmt_array_t`, the instance-key structs (`fsm_instance_key_t`, `fsm_instance_key_component_t`), the fsm structs the generated code initialises or reads (`fsm_delay_t`, `fsm_transition_t`, `fsm_state_t`, the `execution_trace` and `user_data` fields of `fsm_t`), `mmt_memory_t`, the enum values the generated code compiles in (`FSM_EVENT_TYPE_TIMEOUT`, `FSM_ACTION_*`, `MMT_SEC_MSG_DATA_TYPE_*`, `RULE_TYPE_*`), the accessor through which the guards read the opaque `rule_engine_t` (`mmt_sec_rule_engine_get_msg_values`), plus `REQUIRE_PLUGIN`. `rule_info --abi` prints the engine's layout and hash. |
| `rule_abi.plugin_version` | `REQUIRE_PLUGIN`: the oldest rule version this mmt-security loads; the newest is its own version (`mmt_security.version`), so rules must be rebuilt with the engine (doc/rule-abi-stability.md) |
| `mmt_security.version`, `.git`, `.index` | the mmt-security that compiled the rule (same as `rule_version_info_t`) |
| `dpi.ids_from`, `.ids_from_commit` | the label (`mmt_version()`) of the DPI header compiled into `compile_rule`, and its commit. `compile_rule` takes the ids from that header's table, compiled in with it, not from the installed mmt-dpi. It is neither the `src/dpi/mmt_dpi.h` on disk nor the installed mmt-dpi: `make` can regenerate that file without rebuilding `compile_rule`, and the label can be wrong about the table (the committed header says `fd93012d` and holds 6b1c9f53's table). See [rule-abi-stability.md](rule-abi-stability.md#how-the-ids-get-into-a-rule-so). The ids themselves are `dpi.ids`. |
| `dpi.installed`, `.installed_commit` | a separate fact: `mmt_version()` of the `libmmt_core` that `compile_rule` found with `dlopen` where it ran (`compile_rule` does not link it), or `null` if none was found. The ids do not come from it. |
| `dpi.ids_match_installed` | `true` when every pair below resolves to the same ids and type in that installed `libmmt_core`, `false` when one differs, `null` if unknown |
| `dpi.ids` | every `[proto, proto_id, att, att_id, dpi_type]` the rules use, as baked into the `.so`, sorted by proto then att |
| `dpi.ids_hash` | `sha256:` of one line `proto,proto_id,att,att_id,dpi_type\n` per entry of `dpi.ids`, in that order (byte-wise sort on proto, then att) |
| `dpi.plugins` | the plugin files of the installed mmt-dpi that register the protocols the rules use (found by `dladdr` on the protocol name each plugin gives mmt-dpi) or extract their attributes (`dladdr` on each attribute's extraction function), sorted. A `.so` needs them loaded by the engine's mmt-dpi. `libmmt_core` is not a plugin and is not listed, nor are its own protocols (`meta`, `unknown`), so a rule that uses only those has `[]`. `null` if no mmt-dpi was found. |
| `build.compiler` | compiler of the `.so`, from its predefined macros (`gcc __VERSION__` or `clang __clang_version__`) |
| `build.target` | target of that compiler, from its predefined macros (`__x86_64__`, `__aarch64__`, `__linux__`, `__GLIBC__`...), named as `gcc -dumpmachine` names it, e.g. `x86_64-linux-gnu`. With `-m32` it is `i686-linux-gnu`. A vendor part `gcc -dumpmachine` may add is not in the macros and not recorded (Red Hat's `aarch64-redhat-linux` gives `aarch64-linux-gnu`). |
| `build.cflags` | the arguments `compile_rule` passed to `/usr/bin/gcc`, in their order, with the C file written `{source}` and the `.so` written `{output}`. The extra option of `compile_rule` comes last, after the source, so its `-l` libraries are linked. `null` with `-c`, where the C is compiled elsewhere. |
| `build.glibc_min` | highest `GLIBC_x.y` symbol version the `.so` needs. `compile_rule` links twice to measure it. `null` with `-c`. |
| `build.os` | `PRETTY_NAME` of `/etc/os-release` |
| `build.builder` | `$MMT_SEC_BUILDER`, or `null` when it is not set. The host name is not recorded, since the `.so` may be distributed. CI sets it to the URL of the run. |
| `build.date` | UTC build time, or `$SOURCE_DATE_EPOCH` when set; `null` when that time has no date (`gmtime_r` fails) or `$SOURCE_DATE_EPOCH` is not a number |

Every string is UTF-8: a byte that is not valid UTF-8 (e.g., in a Latin-1 file
name) becomes U+FFFD. `compile_rule` rejects an extra gcc option longer than
about 9,900 bytes with an error, instead of truncating it.

`MMT_SEC_BUILD_INFO_NO_DPI=1` makes `compile_rule` skip looking for an
installed mmt-dpi (`dpi.installed`, `ids_match_installed` and `plugins` are then
`null`).

## 4.4 Comparisons in a boolean expression

A comparison (`==`, `!=`, `<`, `<=`, `>`, `>=`) compares two numbers or two
strings:

- two numbers compare as numbers, including arithmetic, e.g.,
  `(udp.dest_port - udp.src_port) < (udp.len - 8)`;
- two strings: when every operand is a string attribute, e.g.,
  `http.method < http.user_agent`, the order is the one of `mmt_mem_cmp` —
  **the data size first, then `memcmp`** — so `DELETE` (6) `> a` (1) here
  though `strcmp` would say `<`. Otherwise — a string constant or an
  embedded function — the order is the lexicographic one of `strcmp`, e.g.,
  `http.method < 'HEAD'`;
- a string with a number is an error: `compile_rule` refuses the rule, e.g.,
  `(http.method < 5)` or `(http.method < (udp.len - 8))`. The one exception is
  `proto.att == 0` and `proto.att != 0` on a string attribute: the presence
  test of the attribute, e.g., `(ip.src != 0)`;
- the return type of an embedded `#function` is not known to `compile_rule`:
  it decides nothing, so a function call is compared as a string unless
  another operand is a number, e.g., `(#is_exist(dicom.pdu_type) >= 0)`.

# 5. Default values

In the XML file of a rule, if an attribute is absent then its value is set by default:

- `property`, `operator`:
   + `value` : `COMPUTE` (=> only one `<event>` is required. Thus `delay_min` and `delay_max` must be 0)
   + `delay_units`: `s`
   + `delay_min`: 0
   + `delay_max`: 0
   
An example of `COMPUTE`rule:

```XML
<property property_id="11" type_property="EVASION" 
    description="IP packet size incorrect">
    <event value="COMPUTE" event_id="1" 
           description="Packet size incorrect"
           boolean_expression="((meta.packet_len &lt; 34)"/>
</property>
```

 
# 6. Write a high performance rule
 
 To write a rule having a high performance one need to:
 
 - use only the proto.att in boolean expression when need. 

   - Please refer to the usage of function `is_exist` in section 2.3 to get an example.
   - TCP flag attributes (`tcp.flags`, `tcp.fin`, `tcp.syn`, `tcp.rst`, `tcp.psh`, `tcp.ack`, `tcp.urg`, `tcp.ece`, `tcp.cwr`) are present in every TCP packet, also when their value is 0, so a rule can test, e.g., `(tcp.flags == 0)` (TCP NULL scan, rule 42) or `(tcp.ack == 0)`.
   
     Up to version 1.2.20, MMT-Security dropped these attributes when their value was 0, so such tests never matched, and adding `(tcp.rst == 1)` to an expression made MMT-Security skip it on the packets without RST. This is no longer the case: write `(tcp.flags == 4)` rather than `((tcp.flags == 4) && (tcp.rst == 1))`.

 - reduce `delay_max` of a rule to a suitable value. 

 	When having a higher value of `delay_max` MMT-Security creates more rule instances to correlate different events of different packets. When `delay_max` is zero, the rule is call simple rule, MMT-Security verifies the rule and gives verdict immediately without creating any rule instances. A simple rule is verified much faster than a complex one that has non-zero `delay_max`.
 	
 	At 10Gbps, MMT-Security can verify 12400 simple rules or 600 complex rules.
 
 - optimize implementation of embedded functions.

	 - The embedded functions are called each time their boolean expressions are verified. Consequently, rather than initialize something, for example, connection to database, inside these functions, one can do such a task, only once, inside function `on_load` then store the connection into a static local variable that will be used inside the embedded functions.
	
	 - alway use embedded function with `static inline` keyword. For more information about advantage of `inline`, please refer to document of gcc: [An Inline Function is As Fast As a Macro](https://gcc.gnu.org/onlinedocs/gcc/Inline.html)

# 7. Rules on a protocol plugin

A rule can use the attributes of a protocol that an MMT-DPI plugin adds (a `.so` in the MMT-DPI plugin folder, for example one built with [mmt-plugin-generator](https://github.com/Montimage/mmt-plugin-generator)). Three things differ from rules on built-in protocols:

1. **The plugin must be installed when mmt-security is built.** mmt-security does not look protocols up at run time: `make gen_dpi` writes `src/dpi/mmt_dpi.h` from the protocols MMT-DPI loads at build time, and `compile_rule`, the library and the probe use that table. Install the plugin into the MMT-DPI plugin folder — when it is not the folder MMT-DPI reads by default, set `MMT_DPI_PLUGINS_DIR` to its absolute path so `gen_dpi_header` sees the plugin; the override replaces the whole plugin directory rather than extending it, so link or copy the SDK plugins the engine needs (at least `libmmt_tcpip.so` for TCP/IP traffic) into it as well — then run `make -j1 && make install`. Exposing, removing or replacing a plugin `.so` changes the build-input signature, so the same `make` regenerates the DPI header and rebuilds the DPI-dependent objects and generated rules; cleaning is not needed. Without it, `compile_rule` stops with `Protocol <name> has not implemented yet`. The probe must load the same plugin at run time, since the ids in the table are the plugin's. `src/dpi/mmt_dpi.h` is tracked in git: `make` writes it again with the plugin's protocols, so `git status` then shows it modified. Do not commit it (`git checkout src/dpi/mmt_dpi.h` restores the stock table).
2. **Use the protocol name the plugin registers, as is.** Names are case-sensitive in rules. mmt-plugin-generator registers a plugin's protocol under its label in upper case, so the label `ocpp_example` gives `OCPP_EXAMPLE.action` and `modbus_example` gives `MODBUS_EXAMPLE.function_code`. An extension of a protocol already present in mmt-dpi keeps that protocol's name, so the S7comm and MQTT extension attributes are `s7comm.function_code` and `mqtt.client_id` in lower case. `./rule_info` on the compiled rule lists the resolved `proto.att (proto_id.att_id)`.
3. **Such rules are generally compiled by hand.** Except for the conditionally integrated rules 233-240 documented below, `make sample_rules` and `make deb` compile only `rules/*.xml`, and a stock build has no plugin protocols. Other rules on plugins are kept in `rules/properties_all/` and compiled by hand:

```sh
./compile_rule rules/230.ocpp_heartbeat_flood.so rules/properties_all/230.ocpp_heartbeat_flood.xml
```

Example: rules 230, 231 and 232 use the OCPP 1.6-J plugin `ocpp_example` (mmt-plugin-generator `examples/ocpp`):

| Rule | Detects | Settings (environment) |
|---|---|---|
| `230.ocpp_heartbeat_flood.xml` | a charge point session (`ip.src`, `tcp.src_port`) sending more than LIMIT Heartbeat CALLs within WINDOW seconds; reported once per window | `MMT_SEC_OCPP_HEARTBEAT_LIMIT` (10), `MMT_SEC_OCPP_HEARTBEAT_WINDOW_S` (10) |
| `231.ocpp_charging_limit.xml` | a SetChargingProfile CALL whose first limit is above the site maximum | `MMT_SEC_OCPP_MAX_CURRENT_A` (32), `MMT_SEC_OCPP_MAX_POWER_W` (22000) |
| `232.ocpp_heartbeat_interval_deviation.xml` | a charge point connection whose Heartbeat CALLs stay persistently slower, or faster but below rule 230's flood rate, than the interval the central system instructed (BootNotification answer, accepted ChangeConfiguration of `HeartbeatInterval`); one alert per deviation episode | `MMT_SEC_OCPP_HB_DEV_TOLERANCE` (0.2), `MMT_SEC_OCPP_HB_DEV_CONSECUTIVE` (3); reads rule 230's `MMT_SEC_OCPP_HEARTBEAT_LIMIT` (10) and `MMT_SEC_OCPP_HEARTBEAT_WINDOW_S` (10) |

The settings are read by the rule's `on_load()`. The engine finds `on_load` and `on_unload` with `dlsym()`, so they must not be `static` (a `static` hook is never called and its settings are ignored); `make check` runs `check/check-rule-hooks.sh`, which fails on a rule XML that defines either as `static`.

Detection limits:

- Rule 230 counts per TCP session (`ip.src`, `tcp.src_port`): a flood spread over many connections, with at most LIMIT Heartbeats on each, is not flagged.
- Rule 230's window is in whole seconds: it starts at the whole second of a session's first Heartbeat (`meta.utime`'s `tv_sec`) and a Heartbeat whose second is WINDOW or more later starts the next one, so a window lasts between WINDOW - 1 and WINDOW seconds from its first Heartbeat (about 9 to 10 s at the default).
- Rule 231 checks only the first `chargingSchedulePeriod` (the plugin's `charging_limit_x10`): a SetChargingProfile whose first period is within the maximum and a later one above it is not flagged.
- Rule 232 keys a session by the connection's two endpoints in a fixed order, not one-directionally like rule 230: the BootNotification answer and the ChangeConfiguration request travel CS→CP while the Heartbeat CALLs travel CP→CS, so a one-directional key could never correlate them. A charge point that reconnects (new source port) starts a fresh session whose interval is unknown until its next BootNotification answer.
- Rule 232 learns the instructed interval from the plugin's raw payload JSON — the plugin exposes no typed attribute for it — with small bounded scanners that fail open on anything malformed: the `interval` of a BootNotification CALLRESULT, and the value of a ChangeConfiguration CALL of key `HeartbeatInterval` applied only when its CALLRESULT (matched by `unique_id`) answers `Accepted`. A capture that starts midstream, a Rejected/Unsupported ChangeConfiguration, or an answer with another `unique_id` leaves the interval unchanged (fail open).
- Rule 232 alerts on persistently too-slow and too-fast Heartbeats. A delta from the previous Heartbeat above instructed × (1 + `MMT_SEC_OCPP_HB_DEV_TOLERANCE`), compared in whole seconds, is too slow; one below instructed × (1 - tolerance) but not below the flood floor (see the range ownership below), compared to the microsecond, is too fast. `MMT_SEC_OCPP_HB_DEV_CONSECUTIVE` consecutive deviations in one direction emit one alert (a too-fast one only once its run has also lasted `MMT_SEC_OCPP_HEARTBEAT_WINDOW_S`, counted from the Heartbeat that closed the first too-fast delta, so with a count of 1 it takes a second too-fast delta a window later); that direction then stays silent until a compliant Heartbeat, a deviation in the other direction or a different instructed interval ends the episode. A newly learned interval that differs from the current one also forgets the previous Heartbeat, so the first Heartbeat after the change is not measured; learning the same value again changes nothing. The defaults are conservative: a 20% tolerance absorbs scheduling jitter and the whole-second granularity of the too-slow test, and three consecutive deviations require a persistent change, not one late or extra Heartbeat.
- **Range ownership between rules 230 and 232.** The flood floor is `MMT_SEC_OCPP_HEARTBEAT_WINDOW_S` / `MMT_SEC_OCPP_HEARTBEAT_LIMIT` (10 / 10 = 1 s by default). Rule 232 owns too-fast Heartbeats from that floor up to instructed × (1 - tolerance) (1 s to 48 s for an instructed 60 s), and the too-slow ones; rule 230 owns floods: deltas below the floor, and any connection with more than LIMIT Heartbeats in a window. A delta below the floor neither counts toward nor resets rule 232's too-fast count (so Heartbeats sent in pairs do not hide a fast rate), though it ends a too-slow episode. The too-fast count stays at zero while more than LIMIT Heartbeats fell in rule 230's current window or in the one before it, or within a window of the Heartbeat that closed the run's first too-fast delta, so the pauses of a bursty flood do not add up; the window after a flooded one counts nothing too fast, however much later it starts. When the floor is at or above instructed × (1 - tolerance), rule 232 has no too-fast range.
- Rule 232's limits: a deviation within the tolerance, fewer consecutive deviations than the count (for example a compliant Heartbeat every third one), or a too-fast run shorter than a window, is not flagged; Heartbeats sent on demand (TriggerMessage) count like periodic ones. Excluding rule 230 leaves the flood range detected by no rule. A constant rate just below the floor may exceed rule 230's limit only in some of its windows. A too-fast episode reported before a flood starts is a separate event: both rules then alert on the connection, one for each. Both may also alert on a flood that goes over rule 230's limit only in some windows (for example 3 Heartbeats every 3 s: 10 or 12 per window of 10 s), or when too-fast Heartbeats shortly before a flood have already started the run (seen with two of them; none with a single one for periodic bursts that put more than LIMIT Heartbeats in any WINDOW - 1 seconds). With mmt-probe's `security.ignore-remain-flow = true`, an alert of rule 232 skips rule 230 on the rest of the flow.
- The instructed and observed interval numbers of rule 232 cannot appear as alert attributes (the plugin has no typed attribute carrying them; an upstream plugin attribute for them is a documented gap, not filed here). Its alerts carry the rule id, both endpoints and the message evidence (`OCPP_EXAMPLE.message_type_id`, `action`, `unique_id`), and the raw payload JSON is kept out of alerts with `#mmt_no_export`.

All these rules also reference `ip.src`, `ip.dst`, `tcp.src_port` and `tcp.dest_port` in their event (`(ip.src != ip.dst)`, `(tcp.dest_port > 0)`, the usual idiom of the sample rules), so that each alert carries the two endpoints; an alert only contains the attributes its event uses, and a consumer such as a SOAR needs the addresses to attribute or block. The rules therefore match OCPP over IPv4/TCP.

With mmt-probe, `security.ignore-remain-flow = true` (the default) skips every rule on the rest of a flow once any rule has raised an alert on it. On a flood where a TCP-level rule (for example 56, SYN flooding) fires first on each connection, rule 230 is then never evaluated; set it to `false`, or exclude those rules, where application-level alerts matter.

Synthetic captures in `check/pcap-plugin/` (written by `check/pcap-plugin/gen_ocpp_pcaps.py`, scapy) check the three rules, at the defaults and with each setting, against `check/pcap-plugin/cases` and `check/pcap-plugin/expect/`. `make check` cannot run them, since a stock build cannot compile these rules; it instead runs `check/ocpp_hb_interval.sh`, a gcc unit harness that drives rule 232's embedded C directly and so runs with or without the plugin. With the plugin installed in the MMT-DPI plugin folder:

```sh
make -j1                        # adding the plugin triggers the DPI-dependent rebuild
check/pcap-plugin/run.sh        # compiles rules/*.xml, 230, 231 and 232, runs every case
git checkout src/dpi/mmt_dpi.h  # back to the stock protocol table
```

| Capture | Content | Alerts at the defaults |
|---|---|---|
| `ocpp_230_heartbeat_flood` | CP A: 30 Heartbeats every 250 ms; CP B: 60 every 250 ms (two windows); CP C: 5 every 60 s | 230 × 3 (A once, B twice) |
| `ocpp_231_charging_limit` | SetChargingProfile at 10, 90, 32, 32.1 and 16 A and at 22000 and 30000 W, each answered | 231 × 3 (90 A, 32.1 A, 30000 W) |
| `ocpp_benign` | a normal CP over 10 min (Boot, Authorize, StatusNotification, a Heartbeat every 60 s, SetChargingProfile at 0, 10, 16 and 32 A and at 11000 and 22000 W); a CP at exactly 10 Heartbeats in 2.25 s; a CP at 1 Heartbeat per second for 20 s | none, from any rule |
| `ocpp_232_jitter` | a CP told interval 60 heartbeating with ±5 s jitter (deltas 65, 65, 65, 55 repeated) | none; 232 × 3 with `MMT_SEC_OCPP_HB_DEV_TOLERANCE=0.05` |
| `ocpp_232_deviation` | a CP told interval 60 heartbeating every 120 s (6 Heartbeats) | 232 × 1 (the 4th Heartbeat); none with `MMT_SEC_OCPP_HB_DEV_CONSECUTIVE=6` |
| `ocpp_232_changeconfig` | a CP told interval 60, then an accepted ChangeConfiguration to 30, then Heartbeats every 31 s | none; 232 × 1 with `MMT_SEC_OCPP_HB_DEV_TOLERANCE=0.03` (proves the new interval was applied) |
| `ocpp_232_flood` | a CP told interval 60 then 30 Heartbeats every 250 ms | 230 × 1, 232 silent |
| `ocpp_232_fast` | a CP told interval 60 heartbeating every 30 s (6 Heartbeats) | 232 × 1 (the 4th Heartbeat); none with `MMT_SEC_OCPP_HB_DEV_CONSECUTIVE=6` or `MMT_SEC_OCPP_HB_DEV_TOLERANCE=0.6`; 230 × 3 and 232 silent with `MMT_SEC_OCPP_HEARTBEAT_LIMIT=1 MMT_SEC_OCPP_HEARTBEAT_WINDOW_S=40` |
| `ocpp_232_interval_update` | a CP told interval 60, then 30, then 120 by two accepted ChangeConfiguration, compliant with each | none, also with `MMT_SEC_OCPP_HB_DEV_CONSECUTIVE=1` |
| `ocpp_232_burst_flood` | two CPs told interval 60. CP A: 4 bursts of 15 Heartbeats every 250 ms, one every 30 s; CP B: one Heartbeat, then 16 bursts of 3 Heartbeats every 2.5 s | 230 × 7 (A 4, B 3), 232 silent |

The first three captures pass with mmt-dpi 1.10.3 (`6a0afb46`) and the plugin from mmt-plugin-generator `f8ade97` (`examples/ocpp`, built with the generator's compile and link flags against the 1.10.3 headers). The `ocpp_232_*` captures ship `cases` rows whose alert counts `run.sh` asserts when it is hand-run with the plugin installed; they have no `expect/` CSVs, which only a real plugin run can produce, so `run.sh` skips the CSV diff for them.

Measured on the Federated OCPP 1.6 Intrusion Detection Dataset (Zenodo record 14887131, CC-BY-4.0) with mmt-dpi 1.10.2 (`8e6faf4`), this branch's base (`a78a4fd`), mmt-probe `fbf0c3d` and the plugin from mmt-plugin-generator `220adc1` (retested at `73aa717` with mmt-dpi `main` `b89d409`, mmt-probe `1e00441` and the plugin from mmt-plugin-generator `f8ade97`: same alerts per rule):

- Attack 3 (Heartbeat flooding, 100 fake charge points): rule 230 flags all 100 sessions, on the 11th Heartbeat (2.5 s after each session's first one), and no other session. Normal sessions in attacks 1 and 2 peak at 2 Heartbeats per 10 s.
- Attack 1 (SetChargingProfile changed to 90 A by a MiTM): rule 231 flags 3 228 of the 3 229 manipulated messages (first copies; retransmitted copies are flagged again) and none of the 3 488 genuine 10 A ones; its first alert is on the first manipulated message.

Rules 233-240 use three mmt-plugin-generator plugins built for the mmt-dpi 1.11.0 SDK: `examples/modbus` (`modbus_example`, Modbus/TCP recognized by MBAP content on any TCP port), `examples/s7comm_ext` (attributes on mmt-dpi's `s7comm`) and `examples/mqtt_ext` (attributes on mmt-dpi's `mqtt`):

| Rule | Detects | Settings (environment) |
|---|---|---|
| `233.modbus_unauthorized_write.xml` | client-to-server Modbus write function 5, 6, 15 or 16 on any TCP port. With an allowlist, every write from another IPv4 address alerts; without one, the first write seen from a source alerts | `MMT_SEC_MODBUS_WRITE_ALLOW` (empty; comma-separated IPv4 addresses) |
| `234.modbus_request_flood.xml` | one IPv4 Modbus client/server pair sending more than the request limit from more than the distinct-source-port limit in a fixed window, for Modbus on any TCP port; reported once per window | `MMT_SEC_MODBUS_FLOOD_LIMIT` (20), `MMT_SEC_MODBUS_FLOOD_SOURCE_LIMIT` (10), `MMT_SEC_MODBUS_FLOOD_WINDOW_S` (1) |
| `235.s7comm_write_stop.xml` | client-to-server S7comm Write Var (5), PI service/PLC control (40) or PLC Stop (41) from outside the control allowlist; an empty allowlist reports every such command | `MMT_SEC_S7COMM_CONTROL_ALLOW` (empty; comma-separated IPv4 addresses) |
| `236.mqtt_wildcard_subscribe.xml` | MQTT SUBSCRIBE whose first topic filter contains `#` or `+` from outside the wildcard-subscriber allowlist | `MMT_SEC_MQTT_WILDCARD_ALLOW` (empty; comma-separated IPv4 addresses) |
| `237.mqtt_clientid_clone.xml` | the same MQTT client identifier connecting from two IPv4/TCP source endpoints within the window | `MMT_SEC_MQTT_CLONE_WINDOW_S` (5) |
| `238.mqtt_connect_flood.xml` | one IPv4 MQTT client/broker pair sending more than the CONNECT limit in a fixed window; reported once per window | `MMT_SEC_MQTT_CONNECT_LIMIT` (10), `MMT_SEC_MQTT_CONNECT_WINDOW_S` (1) |
| `239.modbus_exception_burst.xml` | one IPv4 Modbus server/client pair producing more than the exception-response limit in a fixed window, for Modbus on any TCP port; reported once per window | `MMT_SEC_MODBUS_EXCEPTION_LIMIT` (5), `MMT_SEC_MODBUS_EXCEPTION_WINDOW_S` (1) |
| `240.mqtt_publish_injection.xml` | a second IPv4 publisher colliding on a broker topic, with fast publishing sustained for the configured duration; reported once per collision episode | `MMT_SEC_MQTT_DUP_WINDOW_S` (2), `MMT_SEC_MQTT_DUP_MIN_DURATION_S` (30), `MMT_SEC_MQTT_DUP_BROKER_PORT` (1883) |

Rules 233, 234 and 239 keep the original literal port-502 test as the first direction branch, so traffic with a port-502 endpoint follows the previous predicate. When neither endpoint uses port 502, request rules 233 and 234 match packets going toward `ip.server_addr` of their TCP session and response rule 239 matches packets coming from it. MMT-DPI derives that session server endpoint as the peer of the first observed TCP sender; because a Modbus/TCP client normally initiates the connection, this identifies the server when the capture contains the handshake. A capture starting midstream can invert the inference, and a non-502 client endpoint that itself uses source port 502 is not accepted by the non-502 branch because it is indistinguishable from port-502 return traffic. Port 502 is therefore a preserved compatibility case, not a configurable restriction: no server-port parameter is needed because classified Modbus on every other port is accepted.

Rule 233's default `MMT_SEC_MODBUS_WRITE_ALLOW` is empty. In that fallback mode the rule is only change detection: it reports the first write seen from each IPv4 source once, so a capture that starts with legitimate engineering writes alerts at capture start. To use it as an authorization control, derive writer addresses from known-normal traffic, for example with `tshark -r normal.pcap -d tcp.port==5020,mbtcp -Y 'tcp.dstport == 5020 && (modbus.func_code == 5 || modbus.func_code == 6 || modbus.func_code == 15 || modbus.func_code == 16)' -T fields -e ip.src | sort -u` when the server uses TCP 5020 (substitute the observed server port and direction), review each address as an engineering or control host, and start the probe with those addresses in `MMT_SEC_MODBUS_WRITE_ALLOW` (comma-separated, at most 32 IPv4 entries, for example `192.0.2.10,192.0.2.11`). The variable is parsed when the rule loads; changing it requires reloading the rules or restarting the probe. Entries that are not valid IPv4 addresses are ignored. With a nonempty list every write from another IPv4 address alerts; there is no learning-window delay because no duration is justified by the protocol or the validation data and writes inside such a window would be missed.

Rule 234's two conditions are deliberate. The request-count leg alone cannot separate a flood from normal high-rate polling: the evaluated TU Wien normal-start streams reach 40-41 requests per client/server pair in a fixed one-second window and the Zero-SWARM normal streams reach 45-46, all on one long-lived TCP connection per pair. The validated lab flood instead sends 80 requests in about 20 ms, each on a new client connection, while the supplied low-rate lab polling has at most 3 request-bearing source ports per pair in one second. The default source-port limit of 10 therefore sits above the observed benign fan-out (with more than a threefold margin) and below the validated flood fan-out (eightfold below it); the request limit of 20 is the prior validated value, above the supplied benign maximum of 3 and below the flood's 80, and is only the volume leg of the conjunction. The fan-out count reads a source port from each request itself, but the request direction uses the session server endpoint described above and therefore has the documented midstream-capture limitation. A flood sent over one or a few long-lived connections is outside the validated shape and is missed, as the rule comment declares; batch commissioning or scanning that fans out over many connections can look alike. All three values are deployment parameters parsed when the rule loads.

Rule 235 is scoped to Write Var, PI service/PLC control and PLC Stop Jobs. It does not detect manipulation of process values carried by cyclic userdata PBC BSEND/BRECV (ROSCTR 7, function group 6, subfunction 1), the attack shape of the public KIT S7 data-modification dataset (Zenodo record 15373938): that traffic is not a Write Var Job and has no S7ANY item, area, DB number or address. As of mmt-plugin-generator `0bb1710`, `s7comm_ext` exposes no BSEND/BRECV R_ID, userdata bytes or userdata digest, so a compliant rule cannot compare manipulated and unmodified userdata; the missing fields are tracked in `Montimage/mmt-plugin-generator#191`. A future rule should use those plugin attributes when they exist rather than dropping to raw TCP payload in mmt-security.

Rule 240 detects sustained duplicate publishing rather than a topic name alone. Its collision/activity window defaults to 2 s because the evaluated injection publishes the most consistently visible topic at about 1 Hz (99th percentile below 1.05 s inside an episode), and its duration defaults to 30 s because the normal capture contains a matching 14.035 s burst while each attack episode lasts about 604 s. Both are deployment parameters: fast redundant publishers or a sustained fleet migration can look alike, and a broker on a nonstandard port needs `MMT_SEC_MQTT_DUP_BROKER_PORT`. The rule is IPv4-only and scoped to client-to-server PUBLISH. Topic novelty, topic ownership, the zero-length client identifier, payload size and short-term cadence were evaluated and do not separate the public dataset attack from its normal capture; the rule therefore does not use those weaker signals.

Each rule's XML comment documents its signal, threshold justification, look-alikes, evasions, sources and validation captures. The threshold defaults are deployment parameters, not universal protocol constants. The rules reference `ip.src`, `ip.dst`, `tcp.src_port` and `tcp.dest_port` so alerts carry both endpoints; the Modbus rules also reference `ip.server_addr` for session direction. Consequently their stateful endpoint matching is IPv4-only. The MQTT extension exposes at most the first 63 bytes of `client_id`, `topic_filter` and `topic`; the Modbus plugin and MQTT extension do not reassemble TCP, limitations also stated in the rule comments.

When the plugin directory scanned by mmt-dpi contains `libmmt_tcpip.so` and all three plugin libraries, a stock `make` compiles these rules into `rules/`; `make install` (through `copy_files`) and the deb and rpm packages ship them with the stock rules. `make check` compiles them and additionally runs the `plugin.*` checks in `check/pcap`/`check/expect`. When `MMT_DPI_PLUGINS_DIR` is empty or unset, `make check` derives the scanned directory from `plugindir` in `$(MMT_DPI_DIR)/lib/pkgconfig/mmt-dpi.pc` (falling back to `$(MMT_BASE)/plugins` when pkg-config or that metadata is unavailable); an absolute value of the variable is the scanned directory instead, and a relative value scans no plugin directory. Because an override replaces the whole plugin directory, it must link or copy `libmmt_tcpip.so` (and any other SDK plugins the run needs) beside the three plugin libraries. The content of the effective plugin directory is part of the build-input signature: exposing, removing or replacing one of these plugin `.so` files regenerates the DPI header and rebuilds the DPI-dependent objects and generated rules in the same `make`, without cleaning. Going back to stock cannot rebuild these rules - their XML stays in `rules/properties_all/` - so the same `make` removes their generated `rules/*.so` instead: no stale artifact stays loadable in `rules/` or gets shipped by `make deb`/`make rpm`. A stock mmt-dpi build without the plugins prints one `[SKIP] rules 233-240` line per invocation of any rule-building goal, omits only these rules without error, skips those checks and runs the unchanged built-in-rule checks. The plugin checks exclude unrelated rules 44, 45 and 56 because those rules have known false positives on the lab captures (issue #30); each `check/pcap/plugin.*.opt` file carries the `-x 44,45,56` exclusion. The positive inputs are the synthetic attack validation captures named in `check/pcap/issue53.sha256`; the negative inputs are the matching benign captures, the two general benign-only captures, the rule-233 legitimate-write capture, the rule-234 high-rate polling-burst capture and the non-502 Modbus attack/benign pair generated by `check/gen/modbus_non502_pcap.py` (the attack alerts once from each of rules 233, 234 and 239; the benign row is silent). Rule 239 uses the committed synthetic lab capture pair `plugin.239.modbus-exception-burst.{attack,benign}.pcap`; its attack input produces two rule-239 alerts, one for each server/client exception burst, plus one legitimate rule-233 write co-alert that its expectation records. On a positive plugin row the exact-id comparison reads every plugin rule id (233-240 and, with the PostgreSQL plugin, 251-257), so an unexpected alert from another plugin rule fails the row instead of being filtered away.

Rules 251-257 use the mmt-plugin-generator PostgreSQL plugin `examples/postgresql` (`postgresql_example`, id 951, recognized by conservative PostgreSQL wire content on any TCP port, registered as `POSTGRESQL_EXAMPLE`), built for the mmt-dpi 1.10.2 SDK:

| Rule | Detects | Settings (environment) |
|---|---|---|
| `251.postgresql_auth_failure_burst.xml` | one IPv4 client producing at least the threshold of authentication failures (server-to-client ErrorResponse with SQLSTATE class 28) inside the sliding window: a bounded per-client ring of failure timestamps (64 entries) counts the failures at most the window old, so failures split across a fixed window boundary still reach the threshold; reported once per burst | `MMT_SEC_PG_AUTH_FAIL_THRESHOLD` (5), `MMT_SEC_PG_AUTH_FAIL_WINDOW_S` (60) |
| `252.postgresql_unexpected_login.xml` | a successful login as a forbidden user, or from an IPv4 client outside the allow-list; the startup packet's user is correlated to the session's AuthenticationOk through a bounded per-thread table keyed by the normalized IPv4/TCP 4-tuple; reported once per session | `MMT_SEC_PG_FORBIDDEN_USERS` (`postgres` when unset, empty disables; comma-separated user names), `MMT_SEC_PG_CLIENT_ALLOWLIST` (empty disables; comma-separated IPv4 addresses) |
| `253.postgresql_bulk_copy.xml` | a COPY TO bulk read: a server-to-client CopyOutResponse latches the session; accumulated server-to-client CopyData at or over the byte threshold, or the latched session's CommandComplete row count at or over the row threshold (inclusive `>=` comparisons, so an export of exactly the threshold alerts), alerts once per session per threshold path | `MMT_SEC_PG_COPY_MAX_ROWS` (1000), `MMT_SEC_PG_COPY_MAX_BYTES` (1048576) |
| `254.postgresql_role_admin.xml` | a client-to-server CREATE ROLE, ALTER ROLE, CREATE USER, ALTER USER or GRANT simple query from an IPv4 source outside the admin allow-list; an empty list alerts on every such command. The plugin exposes only the first simple-query keyword per packet, so the rule also scans the TCP payload for every complete, length-consistent 'Q' message and checks each one's first meaningful token (never query text; SQL whitespace and line/block comments may separate the keywords), which catches a role-admin query coalesced after a benign query in one segment. `tcp.p_payload` is wrapped in `#mmt_no_export`, so it feeds the scan but is never serialized into alerts | `MMT_SEC_PG_ADMIN_ALLOWLIST` (empty; comma-separated IPv4 addresses) |
| `255.postgresql_auth_fail_then_success.xml` | authentication failures followed by a successful login from the same IPv4 client: the failures and the success are different connections, so the rule keeps a bounded per-thread table keyed by `ip.client_addr`, one bounded ring (64 timestamps) of failure timestamps per client; each AuthenticationOk counts the failures since the client's last success that are still inside the window, reports once when the count reaches the configured minimum, then clears the ring whether it alerted or not so old failures cannot chain across an intervening success. The class-28 test runs inside the failure hook, which receives `POSTGRESQL_EXAMPLE.sqlstate_class` through `#mmt_no_export` - the attribute feeds the check but is not required present, so the AuthenticationOk packet (which never carries a SQLSTATE) still reaches the completion check. Its alert carries `ip.src`, `ip.dst`, `ip.client_addr`, `ip.server_addr` and `POSTGRESQL_EXAMPLE.auth_result` of that AuthenticationOk | `MMT_SEC_PG_AUTH_SEQ_MIN_FAILURES` (2, range 1-64), `MMT_SEC_PG_AUTH_SEQ_WINDOW_S` (300, range 1-86400) |
| `256.postgresql_sensitive_table_write.xml` | an INSERT INTO, UPDATE or DELETE FROM whose direct target table is in the configured sensitive list, from an IPv4 client outside the writer allow-list; reported once per query packet. The upstream plugin exposes no structured table-name attribute and never statement text, so the rule classifies the leading DML's target table itself from the same bounded `#mmt_no_export(tcp.p_payload)` 'Q'-message scan as rule 254 (SQL whitespace and comments skipped, including around the dot of a qualified name, which PostgreSQL allows; schema-qualified and double-quoted identifiers handled; unquoted parts compare case-insensitively; a qualified configured entry must match the whole name, an unqualified one the final component). Names are stored and compared component-wise, never as one truncated dotted string: each normalized component is at most 63 bytes, a name at most 8 components and 127 normalized bytes in all - an over-long configured entry warns and is ignored, and an over-long name in a query fails closed for that statement rather than matching a different table. No SQL text or table identifier is exported - the alert carries `ip.src`, `ip.dst`, `ip.client_addr`, `POSTGRESQL_EXAMPLE.message_type` and `tcp.payload_len` only. The scan runs on every PostgreSQL client payload rather than trusting the first `query_keyword`, because 'Q' messages can be coalesced in one segment, and it is gated on `POSTGRESQL_EXAMPLE.message_type` - reported for the first complete typed message that ends in the segment without inspecting query text - never on `query_keyword`, whose extractor caps nested block comments: a deeply nested leading comment would otherwise close the gate and hide the write | `MMT_SEC_PG_SENSITIVE_TABLES` (empty disables; up to 64 comma-separated table names, each a normalized qualified name of at most 8 components and 127 bytes, each component at most 63 bytes - longer entries warn and are ignored), `MMT_SEC_PG_WRITER_ALLOWLIST` (empty authorizes no writer; up to 32 comma-separated IPv4 addresses) |
| `257.postgresql_unexpected_copy.xml` | any COPY TO export started toward an IPv4 client outside the copy allow-list, whatever the exported volume: the server-to-client `copyout_response` is directionally unambiguous and needs no statement parsing, and the alert fires once per CopyOutResponse, carrying `ip.src`, `ip.dst`, `ip.client_addr`, `ip.server_addr` and `POSTGRESQL_EXAMPLE.copyout_response`. Deliberately a separate list from `MMT_SEC_PG_CLIENT_ALLOWLIST`: login permission and bulk-export permission are distinct policies | `MMT_SEC_PG_COPY_ALLOWLIST` (empty disables; up to 32 comma-separated IPv4 addresses) |

All seven rules key on the IPv4 `ip.*` session attributes and use `ip.client_addr`/`ip.server_addr` for direction, so they are IPv4-only and follow mmt-dpi's midstream endpoint inference. Rules 254 and 256's payload scans only judge a 'Q' message wholly inside one TCP segment (its declared length fits the payload): a query split across segments is missed, as are commands in extended-protocol Parse messages, inside multi-statement queries after another leading keyword, inside function bodies, and under TLS; rule 256 additionally cannot follow indirect DML (EXECUTE of a prepared statement). Because the plugin's attribute views are per packet, the startup user and the authentication result never share a packet; rules 252, 253 and 255 keep their own bounded `__thread` tables (4096 entries each, oldest-seen eviction) - rule 255 keys the IPv4 client address rather than a 4-tuple because each authentication failure is its own closed connection. A capture that misses the startup packet loses only rule 252's forbidden-user detection for that session; its client allow-list is still evaluated from the AuthenticationOk packet. Rules 254 and 256's `MMT_SEC_PG_ADMIN_ALLOWLIST`/`MMT_SEC_PG_WRITER_ALLOWLIST` have no default-allow semantics: unset or empty means no source is authorized, which is deliberate for "no role administration" or "no sensitive writes" deployments - while rule 252's `MMT_SEC_PG_CLIENT_ALLOWLIST` and rule 257's `MMT_SEC_PG_COPY_ALLOWLIST` go the other way and are INACTIVE when empty. Rule 255's defaults are policy heuristics, not dataset tuning: one failure then a success is the common typo/retry of a legitimate user, two or more inside a short episode is stronger credential-guessing evidence; `MMT_SEC_PG_AUTH_SEQ_MIN_FAILURES=1` makes even a single failure then success alert. Each rule's XML comment documents signal, logic, look-alikes and evasions.

All `MMT_SEC_PG_*` variables are read once in `on_load()`. `doc/postgresql-site-profile.env.example` is a sourceable POSIX shell site profile holding every variable of rules 251-257 with example-only TEST-NET values and the empty/default semantics of each; adapt it, then export the variables before starting the probe (`set -a; . ./doc/postgresql-site-profile.env.example; set +a`). Derive the real values from a benign observation period of the deployment: the allow-lists from the hosts actually seen logging in, exporting or administering roles; the sensitive-table list from the application schema; the thresholds (failures per window, copy rows/bytes, failures-before-success) from the observed upper bounds of legitimate behaviour plus headroom for the mistyped-password and retry cases the comments describe.

The conditional build, packaging, pruning and `plugin.*` check integration follow exactly the rules 233-240 mechanism above (one `[SKIP] rules 251-257` line when `libmmt_tcpip.so` or `mmtp_postgresql_example.so` is missing from the effective plugin directory; positive plugin rows also match rule ids 251-257); the check captures are the deterministic synthetic lab captures generated by `check/gen/postgresql_pcaps.py` (no frame copied from a dataset), whose `.env` files set low thresholds and allow-lists - including rule-253 attack captures whose COPY volumes sit exactly at the configured thresholds to pin the inclusive comparison.

# 8. Scan and web rules 248-250

Rules 248-250 are stock rules (`rules/*.xml`, compiled by `make` and `make check` like the other sample rules). Each is a single-COMPUTE-event rule whose embedded functions keep bounded mutex-protected tables, and whose thresholds are read from the environment by `on_load()`. All three are IPv4-only.

| Rule | Detects | Settings (environment) |
|---|---|---|
| `248.tcp_slow_port_scan.xml` | one IPv4 source reaching more than the configured number of distinct TCP destination ports of one IPv4 host in a fixed window; a port counts on a client SYN (SYN-only and full-connect scans alike) or, for a connection whose handshake was not captured, on the first client segment confirming it (an observed SYN-ACK answered, or client payload toward the session server); reported once per window | `MMT_SEC_TCP_PSCAN_MIN_PORTS` (10, range 1-64), `MMT_SEC_TCP_PSCAN_WINDOW_S` (60, range 1-3600) |
| `249.http_auth_brute_force.xml` | one IPv4 client receiving repeated 401/403 responses to requests on configured authentication path prefixes of one IPv4 server, parsed from the raw `tcp.p_payload`; two windows alert independently, a fast burst and a low-and-slow one, each once per window | `MMT_SEC_HTTP_AUTH_PATHS` (`/api/session,/login`; up to 8 comma-separated prefixes of 63 bytes), `MMT_SEC_HTTP_AUTH_BURST_LIMIT` (20), `MMT_SEC_HTTP_AUTH_BURST_WINDOW_S` (60), `MMT_SEC_HTTP_AUTH_SLOW_LIMIT` (30), `MMT_SEC_HTTP_AUTH_SLOW_WINDOW_S` (600) |
| `250.http_large_download.xml` | two independent signals over parsed HTTP/1.x responses: one response to a configured API path prefix with a body larger than the configured size (reported once per response), and one IPv4 client downloading more than the configured number of response-body bytes from one IPv4 server in a fixed window (reported once per window) | `MMT_SEC_HTTP_DL_API_PATHS` (`/api/`; up to 8 comma-separated prefixes of 63 bytes), `MMT_SEC_HTTP_DL_BODY_LIMIT` (262144), `MMT_SEC_HTTP_DL_CUM_LIMIT` (1048576), `MMT_SEC_HTTP_DL_CUM_WINDOW_S` (60) |

Rules 249 and 250 parse the captured TCP payload themselves because `http.uri` and `http.response` never appear in the same report and header-line attributes are not numeric. A segment that starts an unknown connection is accepted only when it parses as a request line, which fixes the client and server directions; after that the 4-tuple alone chooses the direction, even when client body bytes start with `HTTP/`. Each flow keeps a bounded FIFO (16) of outstanding requests that records each request's path flag and whether the method is HEAD or CONNECT, so pipelined responses match in order. A response to HEAD never carries a body whatever `Content-Length` or `Transfer-Encoding` says; a 2xx answer to CONNECT turns the rest of the connection into opaque tunnel bytes, while a non-2xx answer keeps normal framing. `Transfer-Encoding` (read case-insensitively) wins over `Content-Length`: a final `chunked` coding is decoded across segment boundaries by a bounded state machine — chunk-size lines with extensions, chunk data, per-chunk CRLF, the terminal zero chunk and bounded trailers — in requests and responses alike; any other final coding or a malformed frame consumes the rest of that direction as unparseable (fail closed) rather than resynchronizing by guessing. `Content-Length` delimits fixed bodies and is validated strictly: every `Content-Length` field of a header block is checked case-insensitively, each value must be one or more comma-separated decimal tokens with only optional surrounding whitespace, all tokens and fields must carry the same value, and a decimal beyond the supported maximum (1073741824, the same bound as a chunk size) is rejected — any violation fails the direction closed instead of guessing a boundary. A body-allowed response without either header consumes the rest of the connection; informational 1xx responses other than 101 are bodyless and non-final, status 101 is final for HTTP framing and upgrades the connection (after its header block both directions are opaque tunnel bytes, never parsed as HTTP again), while 204 and 304 are final but bodyless. A segment carries at most 8 parsed messages per direction; messages past that cap are dropped with the rest of the segment, which can misalign the request FIFO and lose messages of the flow. Rule 250 counts only decoded response-body bytes toward its thresholds — never request bytes, chunk framing, trailers or TCP/IP headers — so a retransmitted body segment cannot inflate a total. A header block split across segments loses the bytes already captured (the parser keeps no partial-header buffer). Per direction the first data sequence number seen synchronizes retransmission tracking so bytes are never counted twice, including when a retransmission overlaps bytes past them. Fragmentation before a complete request or status line, mid-capture starts and FIFO overflow are detection limits documented in each rule's XML comment.

The default port-scan values flag the validation scan of 14 ports in about 36 s while a client browsing a handful of ports per minute stays silent. Scans spread over more than the configured window, scans below the count, bare ACK scans and IPv6 traffic do not match.

Synthetic lab captures in `check/pcap/` (written by `check/gen/issue102_scan_pcaps.py` and `check/gen/http/gen_issue102_http.py`, scapy, TEST-NET addresses only) check every rule against `check/expect/`:

| Capture | Content | Alerts at the defaults |
|---|---|---|
| `248.tcp_slow_port_scan.syn.attack` | 14 SYN-only probes to 14 ports of one host in about 36 s, one retransmitted | 248 × 1 |
| `248.tcp_slow_port_scan.connect.attack` | the same 14 ports by full connections | 248 × 1 |
| `248.tcp_slow_port_scan.benign` | 8 ports in 60 s, a payload session, a retransmitted SYN | none |
| `249.http_auth_brute_force.burst.attack` | 22 auth requests answered 401 in about 22 s | 249 × 1 |
| `249.http_auth_brute_force.slow.attack` | 32 auth requests answered 403, one every 20 s | 249 × 1 (slow window only) |
| `249.http_auth_brute_force.benign` | 15 auth failures plus 401s on a non-auth path and 200s | none |
| `249.http_auth_brute_force.pipelined.attack` | one connection pipelining 22 auth-path and 22 non-auth requests, all answered 401 | 249 × 1 |
| `249.http_auth_brute_force.overlap.benign` | three real 401 responses and four outstanding requests, with an overlap-extending retransmission and a retransmitted tail | none (with `MMT_SEC_HTTP_AUTH_BURST_LIMIT=4`; the old double-count reached it) |
| `249.http_auth_brute_force.interim.attack` | three pipelined auth requests answered 100 Continue then 401/204/401 | 249 × 1 (with `MMT_SEC_HTTP_AUTH_BURST_LIMIT=2`) |
| `249.http_auth_brute_force.direction.attack` | a POST body segment beginning `HTTP/` followed by another auth request, both answered 401 | 249 × 1 (with `MMT_SEC_HTTP_AUTH_BURST_LIMIT=2`) |
| `250.http_large_download.single.attack` | one `/api/export` response of 263000 bytes in ~188 segments, one retransmitted | 250 × 1 |
| `250.http_large_download.cumulative.attack` | five responses totaling 9500 body bytes, one close-delimited, one with a retransmitted segment | 250 × 1 (with `MMT_SEC_HTTP_DL_CUM_LIMIT=8192`) |
| `250.http_large_download.benign` | four small downloads totaling about 2400 bytes | none |
| `250.http_large_download.overlap.benign` | one close-delimited `/api/` response of 110 body bytes, with an overlap-extending retransmission and a retransmitted 20-byte tail | none (with `MMT_SEC_HTTP_DL_BODY_LIMIT=120`; the old double-count reached 130) |
| `250.http_large_download.interim.attack` | pipelined non-API then `/api/` requests, the first answered 100 Continue before its small final response, then a 120-byte API response | 250 × 1 (with `MMT_SEC_HTTP_DL_BODY_LIMIT=100`) |
| `250.http_large_download.direction.attack` | a POST body segment beginning `HTTP/` followed by an `/api/` request whose response carries 120 bytes | 250 × 1 (with `MMT_SEC_HTTP_DL_BODY_LIMIT=100`) |
| `249.http_auth_brute_force.chunked.attack` | two auth requests answered 401 with `Transfer-Encoding: chunked`, the chunking split across TCP segments | 249 × 1 (with `MMT_SEC_HTTP_AUTH_BURST_LIMIT=2`) |
| `249.http_auth_brute_force.head.attack` | HEAD then POST on an auth path, the HEAD response carrying Content-Length but no body, both answered 401 | 249 × 1 (with `MMT_SEC_HTTP_AUTH_BURST_LIMIT=2`) |
| `250.http_large_download.head.benign` | HEAD on an API path answered 200 with Content-Length above the limit but no body, then a small GET response | none (with `MMT_SEC_HTTP_DL_BODY_LIMIT=50`) |
| `250.http_large_download.chunked.benign` | a chunked `/api/` response whose 90 decoded body bytes stay under the limit while its raw framing crosses it | none (with `MMT_SEC_HTTP_DL_BODY_LIMIT=100`) |
| `250.http_large_download.chunked.attack` | a chunked `/api/` response of 120 decoded body bytes split across segments, followed by another response | 250 × 1 (with `MMT_SEC_HTTP_DL_BODY_LIMIT=100`) |
| `249_250.http_malformed_cl.benign` | three queued `/api/session` requests; a small 401, then a 200 with the conflicting `Content-Length: 5, 7` followed by bytes shaped like a further large 401 | none (with `MMT_SEC_HTTP_AUTH_BURST_LIMIT=2` and `MMT_SEC_HTTP_DL_BODY_LIMIT=100`; the old numeric-prefix parser skipped 5 bytes, parsed the forged response and alerted on both rules) |
| `249_250.http_upgrade.benign` | an `/api/session` Upgrade request answered 101 Switching Protocols, then upgraded-protocol bytes shaped like a large 401 response | none (with `MMT_SEC_HTTP_AUTH_BURST_LIMIT=1` and `MMT_SEC_HTTP_DL_BODY_LIMIT=100`; the old interim-1xx handling parsed the forged response and alerted on both rules) |

`250.http_large_download.cumulative.attack` runs with `check/pcap/250.http_large_download.cumulative.attack.env` (`MMT_SEC_HTTP_DL_CUM_LIMIT=8192`), which keeps the capture small while exercising the configurable limit; the body limit stays at its 262144 default so only the cumulative signal fires. The focused regression rows likewise read their lowered rule-249 failure or rule-250 body limits from their `check/pcap/*.env` files.
