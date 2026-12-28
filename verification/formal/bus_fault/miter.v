// miter.v -- statement 2 of P-11 (issue #444). Two copies of the block from the
// same reset: copy A sees the bus as driven; copy B sees it with every access A
// refuses replaced by an idle bus. The abstract engine outputs are tied together
// by p11.sby (`connect -set`). Until an escalation, every state bit and engine
// command of the two copies must be equal, except the documented fault/status
// bits (FAULT_CLS, IRQ_PEND.ERROR and the block's fault-window flag). So a
// refused access starts no engine, writes no slot and changes no other register.
module p11_miter (
    input wire clk, input wire rst_n,
    input wire cyc_i, input wire stb_i, input wire we_i,
    input wire [15:0] adr_i, input wire [31:0] dat_i,
    input wire [255:0] root_key, input wire root_key_valid,
    input wire trng_clk, input wire [31:0] trng_out_data, input wire trng_out_valid,
    input wire trng_gated, input wire trng_startup_done, input wire trng_alarm,
    // read data is brought out only so that the abstract engine result buses
    // are not optimized away before `connect` ties them; it is not compared
    output wire [31:0] a_dat, output wire [31:0] b_dat
);
    wire a_err, a_esc, b_esc;
    wire [`KEEP_W-1:0] a_keep, b_keep;
    wire [`DOC_W-1:0]  a_doc, b_doc;
    wire [`ENG_W-1:0]  a_eng, b_eng;

    crypto_rot_top u_a (
        .clk(clk), .rst_n(rst_n), .cyc_i(cyc_i), .stb_i(stb_i), .we_i(we_i),
        .adr_i(adr_i), .dat_i(dat_i), .dat_o(a_dat), .ack_o(), .err_o(a_err), .irq_o(),
        .root_key(root_key), .root_key_valid(root_key_valid), .trng_clk(trng_clk),
        .trng_out_data(trng_out_data), .trng_out_valid(trng_out_valid),
        .trng_gated(trng_gated), .trng_startup_done(trng_startup_done), .trng_alarm(trng_alarm),
        .trng_rst_n(), .trng_out_ready(), .trng_bus_addr(), .trng_bus_we(), .trng_bus_re(),
        .trng_bus_wdata(), .f_keep(a_keep), .f_doc(a_doc), .f_eng(a_eng), .f_esc(a_esc));
    crypto_rot_top u_b (
        .clk(clk), .rst_n(rst_n), .cyc_i(cyc_i), .stb_i(stb_i & ~a_err), .we_i(we_i),
        .adr_i(adr_i), .dat_i(dat_i), .dat_o(b_dat), .ack_o(), .err_o(), .irq_o(),
        .root_key(root_key), .root_key_valid(root_key_valid), .trng_clk(trng_clk),
        .trng_out_data(trng_out_data), .trng_out_valid(trng_out_valid),
        .trng_gated(trng_gated), .trng_startup_done(trng_startup_done), .trng_alarm(trng_alarm),
        .trng_rst_n(), .trng_out_ready(), .trng_bus_addr(), .trng_bus_we(), .trng_bus_re(),
        .trng_bus_wdata(), .f_keep(b_keep), .f_doc(b_doc), .f_eng(b_eng), .f_esc(b_esc));

    reg [2:0] f_cyc;
    initial f_cyc = 3'd0;
    always @(posedge clk) if (f_cyc != 3'd4) f_cyc <= f_cyc + 3'd1;
    always @* if (f_cyc != 3'd4) assume (!rst_n);

    // e1: A escalated in the previous cycle; e2: longer ago (A zeroizes, B does
    // not: the copies legitimately differ from then until reset)
    reg e1, e2;
    initial {e1, e2} = 2'd0;
    always @(posedge clk)
        if (!rst_n) {e1, e2} <= 2'd0;
        else begin e1 <= a_esc; e2 <= e2 | e1; end

    // f_cyc: the unreset registers need the four reset cycles to agree
    wire f_on = (f_cyc == 3'd4);
    always @* if (f_on && !e2) p11_2_state: assert (a_keep == b_keep);
    always @* if (f_on && !e2 && !e1) begin
        p11_2_engine_cmds: assert (a_eng == b_eng);
        // everything but FAULT_CLS, IRQ_PEND.ERROR and the fault-window flag
        p11_2_doc: assert (a_doc[`DOC_W-1:`DOC_FREE] == b_doc[`DOC_W-1:`DOC_FREE]);
    end
`ifndef P11_NO_INV
    // B never sees a violation, so it never escalates and its flag stays clear
    always @* if (f_on && !e2 && rst_n) begin
        p11_2_inv_b_quiet: assert (!b_esc);
        p11_2_inv_b_flag:  assert (!b_doc[0]);
    end
`endif
endmodule
