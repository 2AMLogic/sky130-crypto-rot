# Setup and hold of the paths that start at `root_key_valid` (issue #501), one
# liberty corner and one input-drive condition per openroad session. The input
# arrives 0 ns after the rising edge of `clk`, so each setup slack is the latest
# arrival that corner allows and each hold slack, negated, the earliest.
# Environment: OPENROAD_RV_{LIB,TLEF,LEF,NETLIST,DRIVE,OUT}; DRIVE is `ideal`
# (zero input slew) or a liberty buffer cell to drive the port with.
read_liberty $::env(OPENROAD_RV_LIB)
read_lef $::env(OPENROAD_RV_TLEF)
read_lef $::env(OPENROAD_RV_LEF)
read_verilog $::env(OPENROAD_RV_NETLIST)
link_design crypto_rot_top
set_cmd_units -time ns -capacitance pF
create_clock -name clk -period 20 [get_ports clk]
set port [get_ports root_key_valid]
set_input_delay -clock clk 0 $port
if {$::env(OPENROAD_RV_DRIVE) ne "ideal"} {
    set_driving_cell -lib_cell $::env(OPENROAD_RV_DRIVE) -pin X $port
}
set out $::env(OPENROAD_RV_OUT)

# Every timing endpoint the netlist connects to the port, by module instance.
set ladder {}; set hmac {}; set core {}; set other {}
set names [open $out/fanout.txt w]
foreach pin [get_fanout -from $port -flat -endpoints_only] {
    set name [get_full_name $pin]
    puts $names $name
    if {[string first / $name] < 0} continue
    if {[string match u_kdf/prf/core/* $name]} {
        lappend core $pin
    } elseif {[string match u_kdf/prf/* $name]} {
        lappend hmac $pin
    } elseif {[string match u_kdf/* $name]} {
        lappend ladder $pin
    } else {
        lappend other $pin
    }
}
close $names

foreach group {ladder hmac core other} {
    set pins [set $group]
    if {[llength $pins] == 0} continue
    foreach delay {max min} {
        # One worst path per endpoint (coverage), then the limiting path in full.
        report_checks -from $port -to $pins -path_delay $delay \
            -group_path_count 100000 -endpoint_path_count 1 -sort_by_slack \
            -format json > $out/$group.$delay.json
        report_checks -from $port -to $pins -path_delay $delay \
            -fields {fanout cap slew} -digits 4 > $out/$group.$delay.txt
    }
}
