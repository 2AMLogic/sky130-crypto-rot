# Path detail that `klt sta` does not report: the worst constrained setup
# paths (one per endpoint) with every pin on them, and the full
# unconstrained-endpoint list. Same load order and constraint as the Tcl klt
# generates for this request; make_record.py cross-checks the worst slack
# against klt's. Environment (OPENROAD_ prefix: the
# container-wrapper openroad forwards only those): OPENROAD_STA_LIB _TLEF
# _LEF _NETLIST _TOP
# _PERIOD _OUT (directory for the two reports).
read_liberty $::env(OPENROAD_STA_LIB)
read_lef $::env(OPENROAD_STA_TLEF)
read_lef $::env(OPENROAD_STA_LEF)
read_verilog $::env(OPENROAD_STA_NETLIST)
link_design $::env(OPENROAD_STA_TOP)
set_cmd_units -time ns -capacitance pF
create_clock -name clk -period $::env(OPENROAD_STA_PERIOD) [get_ports clk]
report_checks -path_delay max -group_path_count 10 -endpoint_path_count 1 \
    -sort_by_slack -digits 5 -format json > $::env(OPENROAD_STA_OUT)/paths.json
check_setup -verbose -unconstrained_endpoints > $::env(OPENROAD_STA_OUT)/unconstrained.txt
