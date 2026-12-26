// fv_p10.v -- P-10 (issue #443) on crypto_rot_top: reset, the software
// ZEROIZE command, a synchronized TRNG alarm and the bus-fault escalation each
// clear every register of the P-10 list, and keep them clear while the
// zeroize level is held.
//
// The DUT is crypto_rot_top with observation ports spliced in by gen.py (no
// file under rtl/ is edited); the register list is verification/formal/
// key_regs.py, shared with the structural netlist check (cone_p12.py).
//   f_key    the KEY registers (P-9's set: slots, HMAC K0/inner, SHA-256
//            working registers, AES state and round keys, DRBG Key/V and
//            working values, the seed buffer) and the SCRATCH registers
//            (section 5 "KDF scratch": the KDF context, the ladder's captured
//            derivation parameters and slot metadata). The registered-cleared
//            group -- everything below u_drbg, which clears from trng_if's
//            registered zr_q -- is the low part (f_reg); the direct-cleared
//            group -- the ladder and its PRF, the HMAC engine, the AES engine,
//            the KDF context -- is the high part (f_direct).
//   f_rest   every other register, observed only (gen.py --check-regs
//            accounts for every flip-flop of the block through f_key+f_rest).
//   f_ev     {zr, viol, sw_zeroize_wr, escalate_now, alarm_s2}.
//
// Property. zr is the top-level zeroize level: ~rs2 (reset), the synchronized
// alarm, and the three-cycle software / escalation pulse (zrun_q).
//   p10_direct:  zr one cycle ago  ->  every direct-cleared register is zero.
//   p10_reg:     zr two cycles ago ->  every registered-group register is zero.
// The clears are synchronous, so "after the event" means after clock edges: a
// direct-cleared register is zero at the edge after zr (bound 1); trng_if
// registers zr into zr_q and the DRBG, its AES and the seed buffer clear from
// zr_q, so they are zero at the second edge after zr (bound 2). Evaluated
// every cycle, the same two statements are the hold: while zr stays high the
// registers stay zero (the clear branch wins at every edge where the level is
// high). The p10_ev_* assertions tie each event to zr. All are proven by
// mode prove; the BMC depth is the from-reset base case.
//
// Environment: every input is free after the first cycle. rst_n is low in
// the first cycle -- one reset from an arbitrary initial state -- and free
// afterwards, so a reset in the middle of operation is covered as well. No
// assumption is made about the bus.
//
// Task defines (p10.sby):
//   P10_EARLY_DIRECT  p10_direct claimed in the zr cycle itself: must FAIL
//                     (the bound 1 is tight)
//   P10_EARLY_REG     p10_reg claimed one cycle after zr: must FAIL (bound 2)
//   P10_CLEAN_INIT    assume every P-10 register is zero in the first cycle,
//                     so a counterexample has to LOAD a register before the
//                     event and show it surviving (the controls), and a
//                     cover's nonzero value has to come from a load (vacuity)
//   P10_EARLY_EVENT   a software ZEROIZE claimed to raise zr in the write
//                     cycle itself: must FAIL
//   P10_ONLY_TARGET   drop p10_reg, leaving a netlist control one assertion
//   P10_NETLIST       set by gen.py on the netlist wrapper: no p10_ev_*
//   P10_NO_RESET / P10_NO_ALARM / P10_NO_SW / P10_NO_ESC
//                     leave one event source active (the controls)
//   P10_COVER         one cover per register of p10_covers.v (generated: the
//                     registers a slot release, a derivation start or a seed
//                     word loads; the rest are witnessed by vacuity_tb.v)
`include "p10_defs.vh"

module fv_p10 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         cyc_i,
    input  wire         stb_i,
    input  wire         we_i,
    input  wire [15:0]  adr_i,
    input  wire [31:0]  dat_i,
    input  wire [255:0] root_key,
    input  wire         root_key_valid,
    input  wire         trng_clk,
    input  wire [31:0]  trng_out_data,
    input  wire         trng_out_valid,
    input  wire         trng_gated,
    input  wire         trng_startup_done,
    input  wire         trng_alarm
);
    wire [31:0] dat_o, trng_bus_wdata;
    wire ack_o, err_o, irq_o, trng_rst_n, trng_out_ready, trng_bus_we, trng_bus_re;
    wire [3:0]  trng_bus_addr;
    wire [`P10_KEY_W-1:0]    f_key;
    wire [`P10_REST_W-1:0]   f_rest;
    wire [4:0]               f_ev;
    wire                     f_zr     = f_ev[4];
    wire [`P10_REG_W-1:0]    f_reg    = f_key[`P10_REG_W-1:0];
    wire [`P10_DIRECT_W-1:0] f_direct = f_key[`P10_KEY_W-1:`P10_REG_W];

    crypto_rot_top dut (
        .clk(clk), .rst_n(rst_n),
        .cyc_i(cyc_i), .stb_i(stb_i), .we_i(we_i), .adr_i(adr_i), .dat_i(dat_i),
        .dat_o(dat_o), .ack_o(ack_o), .err_o(err_o), .irq_o(irq_o),
        .root_key(root_key), .root_key_valid(root_key_valid),
        .trng_clk(trng_clk), .trng_out_data(trng_out_data), .trng_out_valid(trng_out_valid),
        .trng_gated(trng_gated), .trng_startup_done(trng_startup_done), .trng_alarm(trng_alarm),
        .trng_rst_n(trng_rst_n), .trng_out_ready(trng_out_ready),
        .trng_bus_addr(trng_bus_addr), .trng_bus_we(trng_bus_we),
        .trng_bus_re(trng_bus_re), .trng_bus_wdata(trng_bus_wdata),
        .f_key(f_key), .f_rest(f_rest), .f_ev(f_ev));

    // ---- environment ----------------------------------------------------
    reg f_init = 1'b1;
    always @(posedge clk) f_init <= 1'b0;
    always @* if (f_init) assume (!rst_n);
`ifdef P10_CLEAN_INIT
    always @* if (f_init) assume (f_key == {`P10_KEY_W{1'b0}});
`endif
`ifdef P10_NO_RESET
    always @* if (!f_init) assume (rst_n);
`endif
`ifdef P10_NO_ALARM
    always @* if (!f_init) assume (!trng_alarm);
`endif
`ifdef P10_NO_SW
    always @* if (!f_init) assume (!f_ev[2]);
`endif
`ifdef P10_NO_ESC
    always @* if (!f_init) assume (!f_ev[1]);
`endif

    // ---- the zeroize level, delayed ---------------------------------------
    reg zr_d1 = 1'b0, zr_d2 = 1'b0;
    always @(posedge clk) begin
        zr_d1 <= f_zr;
        zr_d2 <= zr_d1;
    end

    // ---- P-10 -------------------------------------------------------------
`ifdef P10_EARLY_DIRECT
    always @* p10_direct_early: assert (!f_zr || f_direct == {`P10_DIRECT_W{1'b0}});
`else
    always @* p10_direct: assert (!zr_d1 || f_direct == {`P10_DIRECT_W{1'b0}});
`endif
// P10_ONLY_TARGET leaves a netlist control's target as its only assertion (the
// abc engines do not name the assertion that failed)
`ifdef P10_EARLY_REG
    always @* p10_reg_early: assert (!zr_d1 || f_reg == {`P10_REG_W{1'b0}});
`elsif P10_ONLY_TARGET
`else
    always @* p10_reg: assert (!zr_d2 || f_reg == {`P10_REG_W{1'b0}});
`endif

`ifndef P10_NETLIST
    // ---- every event raises zr ---------------------------------------------
    // The two statements above start at zr; these tie each sampled event to it,
    // for every occurrence. reset: zr in the same cycle. TRNG alarm: the pin
    // sampled at an edge raises zr two cycles later (the synchronizer). An
    // accepted software ZEROIZE write (read off the bus) and an escalation: zr
    // in the next cycle.
    wire f_sw_write = cyc_i && stb_i && we_i && ack_o && adr_i == 16'h0001 && dat_i[0];
    reg f_alarm_d1 = 1'b0, f_alarm_d2 = 1'b0, f_sw_d1 = 1'b0, f_esc_d1 = 1'b0;
    always @(posedge clk) begin
        f_alarm_d1 <= trng_alarm;
        f_alarm_d2 <= f_alarm_d1;
        f_sw_d1    <= f_sw_write;
        f_esc_d1   <= f_ev[1];
    end
    always @* begin
        p10_ev_reset: assert (rst_n || f_zr);
        p10_ev_alarm: assert (!f_alarm_d2 || f_zr);
        p10_ev_sw:    assert (!f_sw_d1 || f_zr);
        p10_ev_esc:   assert (!f_esc_d1 || f_zr);
    end
`ifdef P10_EARLY_EVENT
    // claimed one edge early: must FAIL (the write is reachable, the bound tight)
    always @* p10_ev_sw_early: assert (!f_sw_write || f_zr);
`endif
`endif

`ifdef P10_COVER
    // vacuity: the registers of p10_covers.v can be nonzero in operation,
    // loaded by a real path (P10_CLEAN_INIT rules the initial state out)
    always @* if (!f_init) begin
`include "p10_covers.v"
    end
`endif
endmodule
