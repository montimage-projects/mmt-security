# MMT-Security

This repository contains the following folders:

- `src` : C code of mmt-security
- `rules`: set of official XML rules. An encoded version (*.so) of these rules will be distributed with mmt-sec when using `make deb`. `rules/properties_all` holds a copy of every official rule plus the rules used only for testing; `make check-properties-all` (also run by `make check`) fails if a `rules/*.xml` has no copy there.
- `check`: sample pcap files and expected results to validate mmt-security
- `doc`: [documentation](doc/)
- `test`: diversity of testing code

The repository contains mmt-security toolset:

- `compile_rule`: encode .xml rules into a shared library (file .so)
- `rule_info`: get information of one or all encoded rules
- `mmt_sec_standalone`: use mmt-security to analyse realtime traffic or pcap file
- `mmt_sec_server`: analyse meta-data sent by mmt-probe

# Build

## Pre-requires

Suppose on your machine, you have:

- *MMT-DPI* installed in `/opt/mmt/dpi`. CI builds and checks against MMT-DPI v1.10.3 (see `DPI_VERSION` in `.github/workflows/c-cpp.yml`). Avoid MMT-DPI v1.10.0 to v1.10.2: they lose the TCP payload of reassembled IPv4 fragments ([mmt-dpi#84](https://github.com/Montimage/mmt-dpi/issues/84)), so `make check` 19.SQLI fails.

  The packages built by `make deb` and `make rpm` require MMT-DPI 1.10.3 or later (`Depends: mmt-dpi (>= 1.10.3)`, `Requires: mmt-dpi >= 1.10.3`; the version is `MIN_DPI_VERSION` in the `Makefile`, and an `mmt-dpi` deb built by MMT-DPI's own `make deb` satisfies it as well as a release package does). The DICOM rules read `tcp.payload_len` bytes of `tcp.p_payload`, and MMT-DPI bounds `tcp.payload_len` by the captured bytes only since 1.9.0; 1.10.3 is the release the project tests and pins.

- *libxml2-dev, libpcap-dev, libconfuse-dev* :  `sudo apt-get install libxml2-dev libpcap-dev libconfuse-dev`

- Optional: *hiredis*
```bash
git clone https://github.com/redis/hiredis.git
cd hiredis
make
sudo make install
ldconfig
```

- [`mmt-dpi`](//github.com/montimage/mmt-dpi)

- source code of mmt-security

```bash
git clone https://github.com/Montimage/mmt-security.git
```

## Clean

```bash
cd mmt-security
```
- Do `make clean` to clean compiled objects of mmt-security
- Do `make clean-all` to clean all compiled objects of mmt-security and the ones being generated from mmt-sdk. Thus do this when mmt-sdk has been updated.


## Compile


- compile MMT-Security on its local directory: `make`

- compile sample rules existing in `rules` folder: `make sample_rules`

- enable some modules use: `make [MODULE_NAME=1]+`. Currently `MODULE_NAME` is one of the followings:

    - `REDIS`: this module allows to output to redis. Consequently `hiredis` library must be installed. 
    - `UPDATE_RULES`: this module allows to add or remove rules at runtime. This is enabled by default. To disable this, e.g., in the case we do not need this feature: `MODULE_NAME=0`

- compile mmt-security to get .deb file in order to re-distribute its binary: `make deb` (needs `dpkg-dev`, for `dpkg-shlibdeps`; `dpkg-deb` is in the essential `dpkg` package)  
   You will get a .deb file, e.g., `mmt-security_1.0.1_8d5d7ea_Linux_x86_64.deb`, containing the mmt-security binaries, libraries and compiled rules. The commit part of the name (`8d5d7ea` above) is `nogit` when the tree has no git metadata git can read, e.g., a tarball — the same holds for the rpm's `Release:` tag.
   To install this deb file on a new debian-based machine, install the `mmt-dpi` package (the bound, `MIN_DPI_VERSION` in the `Makefile`, is 1.10.3 or later) first — either a package from the [MMT-DPI releases](https://github.com/Montimage/mmt-dpi/releases) or a deb built by MMT-DPI's own `make deb` — then use: `sudo dpkg -i file_name.deb`. An MMT-DPI installed from source (`make install`) registers no `mmt-dpi` package, so `dpkg -i` fails on the dependency: install an `mmt-dpi` deb instead.

- install mmt-security on the current machine: `make install`

- debug MMT-Security: `make DEBUG=1`


- if you want to check MMT-Security using Valgrind DRD or Helgrind, you should do `make DEBUG=1 VALGRIND=1`. The option `VALGRIND=1` adds some instruction allowing Valgrind bypass atomic operations that usually causes false positive errors in Valgrind.

## Install directory

By default, MMT-Security will be installed on `/opt/mmt/security`. 
We can change the directory by giving giving a new directory name to `INSTALL_DIR` parameter when doing `make` and `make install`. For example:

```
make INSTALL_DIR=/home/tata/security
make install INSTALL_DIR=/home/tata/security
```

# Execution

MMT-Security binary files can be obtained by compiling its source code or installing its distribution file (*.deb).

## compile_rule
This application parses rules in .xml file, then compile to a plugin .so file.

```bash
#to generate .so file
./compile_rule rules/40.TCP_SYN_scan.so rules/40.TCP_SYN_scan.xml 
#to generate code c (for debug)
./compile_rule rules/40.TCP_SYN_scan.c rules/40.TCP_SYN_scan.xml -c
```

To compile all rules existing in the folder `rules`, use the following command:

```bash
make sample_rules
```

## rule_info

This application prints information of rules encoded in a binary file (.so).

```bash
#print information of all available plugins
./rule_info
#print information of rules encoded in `rules/40.TCP_SYN_scan.so`
./rule_info rules/40.TCP_SYN_scan.so
#print the build information of `rules/40.TCP_SYN_scan.so` (indented, or one JSON line)
./rule_info --build-info rules/40.TCP_SYN_scan.so
./rule_info --build-info --json rules/40.TCP_SYN_scan.so
```

Every compiled rule records where and how it was built: the rule ABI hash, the
mmt-security version, the label of the DPI header its ids come from and the
installed mmt-dpi (two separate facts), the (proto, att) ids it uses and their
hash, the mmt-dpi plugins that register its protocols or extract its
attributes, the compiler, target, gcc arguments, minimum glibc, OS, builder
(`$MMT_SEC_BUILDER`, else none) and the SHA-256 of its XML. It is exported by
`mmt_sec_get_rule_build_info()` and stored in the ELF note `.note.mmt.build`
(`readelf -n`). The fields are listed in [doc/rule.md](doc/rule.md#43-build-information-of-a-compiled-rule).

## mmt_sec_standalone

This application can analyze
 
- either real-time traffic by monitoring a NIC,
- or traffic saved in a pcap file. The verdicts will be printed to the current screen.

```bash
./mmt_sec_standalone [<options>]
Option:
   -t <trace file>: Gives the trace file to analyse.
   -i <interface> : Gives the interface name for live traffic analysis.
   -c <string>    : Gives the range of logical cores to run on, e.g., "1,3-8,16"
   -x <string>    : Gives the range of rules id to be excluded, e.g., "99,107-1010".
   -m <string>    : Attributes special rules to special threads using format (lcore:range) e.g., "(1:1-8,10-13)(2:50)(4:1007-1010)".
                    A value of 100000 or more in a -c, -x or -m range is rejected with an error:
                    the mask parser uses a table of 100000 entries; before, a range reaching
                    that bound could write past it.
   -f <string>    : Output results to file, e.g., "/home/tata/:5" => output to folder /home/tata and each file contains reports during 5 seconds 
   -r <string>    : Output results to redis, e.g., "localhost:6379"
   -g             : Ignore the rest of a flow when an alert was detetected on the flow.
   -R             : Enable IP defragmentation and TCP reassembly in MMT-DPI.
                    Rules using tcp.tcp_session_payload_up or tcp.tcp_session_payload_down (e.g., rule 67) need it.
                    It costs memory, as MMT-DPI keeps the payload of each TCP flow (at most 4 MB per flow).
                    A reassembled stream that does not fit in "input.max_message_size" (mmt-security.conf) is skipped:
                    such rules see a flow only until its stream reaches that size.
   -v             : Verbose.
   -l             : Prints the available rules then exit.
   -h             : Prints this help.
   
#online analysis on eth0
./mmt_sec_standalone -i eth0
#to see all parameters, run ./mmt_sec_standalone -h
#verify a pcap file
./mmt_sec_standalone -t check/pcap/16.two_successive_SYN.pcap 
#verify a pcap file with the rules on reassembled TCP streams, e.g., rule 67
#  (-g: one alert per flow, as such a rule matches every later packet of the flow)
./mmt_sec_standalone -R -g -t check/pcap/67.EICAR_TCP_reassembly.pcap

```

TCP reassembly is off by default, as it keeps the payload of every TCP flow in memory (at most 4 MB per flow by default in MMT-DPI).
Without `-R`, a rule that needs `tcp.tcp_session_payload_up` or `tcp.tcp_session_payload_down` never fires; with `-v`, `mmt_sec_standalone` prints a hint about `-R` when such a rule is loaded.

What `-R` costs:

- **Memory and time.** On `bigFlows.pcap` (791,615 packets, all rules), RSS grows from about 206 MB to 624 MB, and the run time from about 5.6 s to 6.3 s.
- **`input.max_message_size`.** The reassembled stream of a flow is copied into the message of each of its packets, after all the other attributes. Once it no longer fits in the room left in the message, it is skipped for that packet, and so for the rest of the flow: a rule on the stream only sees a flow until its stream reaches about `input.max_message_size` bytes. The other attributes of the packet are not affected. `mmt_sec_standalone` warns once, at the first skipped stream, and prints the number of skipped streams at the end. `input.max_message_size` is 32824 bytes in the shipped `mmt-security.conf` (3000 when no `mmt-security.conf` is found). Raising it lets rules see longer streams, but every message is allocated with that size, so it costs that much memory for each message waiting in the rule threads' buffers (`security.smp.ring_size`).
In mmt-probe, the same is done by `enable-ip-defragmentation = true` and `enable-tcp-reassembly = true`.

### Alert aggregation

A high-rate attack can otherwise make a rule emit almost one alert per packet. `output.aggregate_window_ms` in `mmt-security.conf` optionally aggregates repeated callbacks of one rule and verdict type within a time window. It is `0` (off) by default, preserving the historical one-callback-per-verdict behavior exactly. When enabled, the first alert is immediate and unchanged, later alerts carry the number of suppressed occurrences, a pending count is flushed when the handler closes, and output is bounded to one alert per window per rule, verdict type and security worker. The exact semantics, compatibility representation and probe/STIX boundary are documented in [doc/verdict.md](doc/verdict.md#alert-aggregation).

## mmt_sec_server

This application receives meta-data, calling `messages`, from mmt-probe via internet or Unix sockets and then analyse them.

```bash
./mmt_sec_server -h
MMT-Security version 1.1.2 (14bade8 - Apr 24 2017 18:00:35)
./mmt_sec_server [<option>]
Option:
   -p <number/string> : If p is a number, it indicates port number of internet domain socket otherwise it indicates name of unix domain socket. Default: 5000
   -n <number> : Number of threads per process. Default = 1
   -c <string> : Gives the range of logical cores to run on, e.g., "1,3-8,16"
   -x <string> : Gives the range of rules id to be excluded from verification, e.g., "1,3-8,16"
   -m <string> : Attributes special rules to special threads e.g., "(1:10-13)(2:50)(4:1007-1010)"
               : A value of 100000 or more in a -c, -x or -m range is rejected with an error:
                 the mask parser uses a table of 100000 entries; before, a range reaching
                 that bound could write past it.
   -f <string> : Output results to file, e.g., "/home/tata/:5" => output to folder /home/tata and each file contains reports during 5 seconds 
   -r <string> : Output results to redis, e.g., "localhost:6379"
   -v          : Verbose.
   -l          : Prints the available rules then exit.
   -h          : Prints this help.
```

# Auto testing

After modified code, you should run `make check` to validate the modifications.
Use `make check VAL=1` to check memory leak using valgrind (thus valgrind need to be installed before).

These commands will do the followings:

- run `mmt_sec_standalone` to check all properties in `rules`
against the pcap files in `check/pcap/`

- compare the alerts generated by each run with the expected ones in `check/expect/`

`check/pcap/X.opt`, if it exists, gives more options of `mmt_sec_standalone` for `check/pcap/X.pcap`, e.g., `-R -g`.

When the plugin directory scanned by mmt-dpi contains `libmmt_tcpip.so` and the Modbus, S7comm and MQTT protocol plugins, a stock `make` compiles rules 233-240 from `rules/properties_all/`; `make install` (through `copy_files`) and the deb and rpm packages include them with the stock rules. `make check` also compiles them and runs the `plugin.*` attack and benign captures. When `MMT_DPI_PLUGINS_DIR` is empty or unset, `make check` derives the scanned directory from `plugindir` in `$(MMT_DPI_DIR)/lib/pkgconfig/mmt-dpi.pc` (falling back to `$(MMT_BASE)/plugins` when pkg-config or that metadata is unavailable); an absolute value of the variable is the scanned directory instead, and a relative value makes mmt-dpi scan no plugin directory. An override replaces the whole plugin directory rather than extending it, so it must link or copy `libmmt_tcpip.so` (and any other SDK plugins the run needs) beside the three protocol plugins. The content of the effective plugin directory is a build input: exposing, removing or replacing a plugin `.so` regenerates `src/dpi/mmt_dpi.h` and rebuilds the DPI-dependent objects and generated rules in the same `make`, without cleaning. When a required plugin is absent the same `make` also removes the generated `rules/*.so` of rules 233-240 - their XML stays in `rules/properties_all/`, so stock cannot rebuild them - and no stale artifact keeps being loaded from `rules/` or shipped by `make deb`/`make rpm`. Without those plugins any rule-building goal prints one `[SKIP] rules 233-240` line per `make` invocation, omits only those rules without error, and `make check` skips only those plugin-dependent checks. The same conditional mechanism applies to rules 251-257 when `libmmt_tcpip.so` and the `postgresql_example` plugin (`mmtp_postgresql_example.so`) are in the scanned directory: a stock `make` then compiles them, `make install`/`copy_files`/`deb`/`rpm` ship them, `make check` runs their `plugin.*` captures, and without the plugin every rule-building goal prints one `[SKIP] rules 251-257` line per invocation and `make check` skips only those checks. See `doc/rule.md`, section 7.

The log of each run can be found in `/tmp/` 

# Documentation

[doc](doc/)
