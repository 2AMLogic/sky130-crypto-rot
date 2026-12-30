// miter.v -- statement 2 of P-4 (issue #445). Two copies of the block from the
// same reset see the same bus, root key and TRNG pins. The engine outputs are
// free in source set A. p4.sby ties every control output and the key ladder's
// PRF across the copies, so the copies agree on every engine handshake and on
// every slot value. Only the three result carriers differ: the AES
// `block_out`, the HMAC `mac` and the DRBG `blk_data`, free and independent in
// each copy at every cycle. A read at any address that depends on a carrier
// shows it here at every state and over time, whatever the engines do.
module p4_miter (
    input wire clk, input wire rst_n,
    input wire cyc_i, input wire stb_i, input wire we_i,
    input wire [15:0] adr_i, input wire [31:0] dat_i,
    input wire [255:0] root_key, input wire root_key_valid,
    input wire trng_clk, input wire [31:0] trng_out_data, input wire trng_out_valid,
    input wire trng_gated, input wire trng_startup_done, input wire trng_alarm,
    // brought out only so that the carriers are not optimised away before
    // `connect` ties the control; compared below
    output wire [31:0] a_dat, output wire [31:0] b_dat
);
    wire a_ack, a_err, a_irq, b_ack, b_err, b_irq;
    wire [`KEEP_W-1:0] a_keep, b_keep;

    crypto_rot_top u_a (
        .clk(clk), .rst_n(rst_n), .cyc_i(cyc_i), .stb_i(stb_i), .we_i(we_i),
        .adr_i(adr_i), .dat_i(dat_i), .dat_o(a_dat), .ack_o(a_ack), .err_o(a_err), .irq_o(a_irq),
        .root_key(root_key), .root_key_valid(root_key_valid), .trng_clk(trng_clk),
        .trng_out_data(trng_out_data), .trng_out_valid(trng_out_valid),
        .trng_gated(trng_gated), .trng_startup_done(trng_startup_done), .trng_alarm(trng_alarm),
        .trng_rst_n(), .trng_out_ready(), .trng_bus_addr(), .trng_bus_we(), .trng_bus_re(),
        .trng_bus_wdata(), .f_keep(a_keep));
    crypto_rot_top u_b (
        .clk(clk), .rst_n(rst_n), .cyc_i(cyc_i), .stb_i(stb_i), .we_i(we_i),
        .adr_i(adr_i), .dat_i(dat_i), .dat_o(b_dat), .ack_o(b_ack), .err_o(b_err), .irq_o(b_irq),
        .root_key(root_key), .root_key_valid(root_key_valid), .trng_clk(trng_clk),
        .trng_out_data(trng_out_data), .trng_out_valid(trng_out_valid),
        .trng_gated(trng_gated), .trng_startup_done(trng_startup_done), .trng_alarm(trng_alarm),
        .trng_rst_n(), .trng_out_ready(), .trng_bus_addr(), .trng_bus_we(), .trng_bus_re(),
        .trng_bus_wdata(), .f_keep(b_keep));

    // same reset discipline as props.vh
    reg [2:0] f_cyc;
    initial f_cyc = 3'd0;
    always @(posedge clk) if (f_cyc != 3'd4) f_cyc <= f_cyc + 3'd1;
    always @* if (f_cyc != 3'd4) assume (!rst_n);

    wire [6:0] f_a  = adr_i[6:0];
    wire       f_hi = |adr_i[15:7];
`include "ref_windows.vh"
    // the addresses allowed to differ: the three result windows of 0009
    wire f_in_window = !f_hi & (ref_w_aes | ref_w_hmac | ref_w_drbg);

    // f_on: the registers without a reset have had the reset cycles to agree
    wire f_on = (f_cyc == 3'd4);
    // dat_o is a bus transfer only while an access is selected; a selected
    // access to an undefined address (adr_i[15:7] nonzero) returns zero in err_o
    wire f_sel = cyc_i & stb_i;
    always @* if (f_on) begin
        p4_2_state: assert (a_keep == b_keep);
        p4_2_ack:   assert (a_ack == b_ack);
        p4_2_err:   assert (a_err == b_err);
        p4_2_irq:   assert (a_irq == b_irq);
        p4_2_dat:   assert (!f_sel || f_in_window || (a_dat == b_dat));
    end
endmodule
