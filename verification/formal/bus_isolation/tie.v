// tie.v -- the checks behind the signals p1.sby ties across the two copies of
// miter.v (issue #488). Each is a two-copy product of the real engine module:
// equal control inputs, free and independent key and data, and the tied
// outputs (with the control registers, as inductive invariants) asserted equal.

`define RESET_FIRST \
    reg [2:0] f_cyc; initial f_cyc = 3'd0; \
    always @(posedge clk) if (f_cyc != 3'd4) f_cyc <= f_cyc + 3'd1; \
    wire f_on = (f_cyc == 3'd4);

`ifdef TIE_AES
// aes_core: its own control over free round-function results (aes_tie.v)
module tie_miter (
    input wire clk, input wire zeroize, input wire start, input wire decrypt,
    input wire [127:0] block_a, input wire [127:0] block_b,
    input wire [127:0] key_a, input wire [127:0] key_b,
    output wire [127:0] out_a, output wire [127:0] out_b
);
    wire busy_a, busy_b, done_a, done_b;
    wire [15:0] ctl_a, ctl_b;
    aes_core u_a (.clk(clk), .zeroize(zeroize), .start(start), .decrypt(decrypt),
        .block_in(block_a), .key_in(key_a), .busy(busy_a), .done(done_a), .block_out(out_a), .f_ctl(ctl_a));
    aes_core u_b (.clk(clk), .zeroize(zeroize), .start(start), .decrypt(decrypt),
        .block_in(block_b), .key_in(key_b), .busy(busy_b), .done(done_b), .block_out(out_b), .f_ctl(ctl_b));
    `RESET_FIRST
    always @* if (f_cyc != 3'd4) assume (zeroize);
    always @* if (f_on) begin
        tie_aes_busy: assert (busy_a == busy_b);
        tie_aes_done: assert (done_a == done_b);
        tie_inv:      assert (ctl_a == ctl_b);
    end
endmodule
`endif

`ifdef TIE_SHA
// the real sha256_core: its handshake does not depend on the data bytes
module tie_miter (
    input wire clk, input wire rst_n, input wire scrub,
    input wire in_valid, input wire in_last, input wire in_empty,
    input wire [7:0] data_a, input wire [7:0] data_b,
    output wire [255:0] out_a, output wire [255:0] out_b
);
    wire rdy_a, rdy_b, dv_a, dv_b;
    wire [79:0] ctl_a, ctl_b;
    sha256_core u_a (.clk(clk), .rst_n(rst_n), .scrub(scrub), .in_valid(in_valid), .in_ready(rdy_a),
        .in_data(data_a), .in_last(in_last), .in_empty(in_empty), .digest(out_a), .digest_valid(dv_a), .f_ctl(ctl_a));
    sha256_core u_b (.clk(clk), .rst_n(rst_n), .scrub(scrub), .in_valid(in_valid), .in_ready(rdy_b),
        .in_data(data_b), .in_last(in_last), .in_empty(in_empty), .digest(out_b), .digest_valid(dv_b), .f_ctl(ctl_b));
    `RESET_FIRST
    always @* if (f_cyc != 3'd4) assume (!rst_n);
    always @* if (f_on) begin
        tie_sha_in_ready:     assert (rdy_a == rdy_b);
        tie_sha_digest_valid: assert (dv_a == dv_b);
        tie_inv:              assert (ctl_a == ctl_b);
    end
endmodule
`endif

`ifdef TIE_HMAC
// the real hmac_sha256 sequencer over a free hash core whose in_ready and
// digest_valid are tied (TIE_SHA). key_long = 0 and key_len are constants at
// both instances of the design.
module tie_miter (
    input wire clk, input wire rst_n, input wire clear, input wire start,
    input wire in_valid, input wire in_last, input wire in_empty,
    input wire [7:0] data_a, input wire [7:0] data_b,
    input wire [255:0] key_a, input wire [255:0] key_b,
    output wire [255:0] out_a, output wire [255:0] out_b
);
    wire rdy_a, rdy_b, mv_a, mv_b, busy_a, busy_b;
    wire [31:0] ctl_a, ctl_b;
    wire [15:0] core_a, core_b;
`define SEQ(U, K, D, RDY, OUT, MV, BUSY, CTL, CORE) \
    hmac_sha256 U (.clk(clk), .rst_n(rst_n), .clear(clear), .start(start), \
        .key_long(1'b0), .key(K), .key_len(6'd32), \
        .lk_valid(1'b0), .lk_ready(), .lk_data(8'd0), .lk_last(1'b0), .lk_empty(1'b0), \
        .in_valid(in_valid), .in_ready(RDY), .in_data(D), .in_last(in_last), .in_empty(in_empty), \
        .mac(OUT), .mac_valid(MV), .busy(BUSY), .f_ctl(CTL), .f_core(CORE));
    `SEQ(u_a, key_a, data_a, rdy_a, out_a, mv_a, busy_a, ctl_a, core_a)
    `SEQ(u_b, key_b, data_b, rdy_b, out_b, mv_b, busy_b, ctl_b, core_b)
    `RESET_FIRST
    always @* if (f_cyc != 3'd4) assume (!rst_n);
    always @* if (f_on) begin
        tie_hmac_in_ready:  assert (rdy_a == rdy_b);
        tie_hmac_mac_valid: assert (mv_a == mv_b);
        tie_hmac_busy:      assert (busy_a == busy_b);
        // the hash core's control inputs, which TIE_SHA assumes equal
        tie_hmac_core_in:   assert (core_a == core_b);
        tie_inv:            assert (ctl_a == ctl_b);
    end
endmodule
`endif

`ifdef TIE_DRBG
// the real drbg_top and ctr_drbg; the seed and every AES block free per copy.
// trng_if is the P-4 shell: its handshake is tied (it has no key input; its
// inputs are the shared pins and seed_req / seed_release, inside tie_inv), and
// aes busy / done are tied (TIE_AES).
module tie_miter (
    input wire clk, input wire rst_n, input wire sw_zeroize,
    input wire req_inst, input wire req_reseed, input wire req_gen,
    input wire [10:0] gen_bits_a, input wire [10:0] gen_bits_b,
    input wire trng_clk, input wire [31:0] trng_out_data, input wire trng_out_valid,
    input wire trng_gated, input wire trng_startup_done, input wire trng_alarm,
    output wire [127:0] out_a, output wire [127:0] out_b
);
    wire busy_a, busy_b, done_a, done_b, seeded_a, seeded_b, rr_a, rr_b, az_a, az_b;
    wire [1:0] err_a, err_b;
    wire [127:0] ctl_a, ctl_b;
`define DRBG(U, GB, BUSY, DONE, ERR, SEEDED, RR, AZ, OUT, CTL) \
    drbg_top U (.clk(clk), .rst_n(rst_n), .sw_zeroize(sw_zeroize), \
        .req_inst(req_inst), .req_reseed(req_reseed), .req_gen(req_gen), .gen_bits(GB), \
        .busy(BUSY), .done(DONE), .err(ERR), .seeded(SEEDED), .reseed_required(RR), \
        .alarm_zeroized(AZ), .blk_valid(), .blk_last(), .blk_data(OUT), \
        .trng_clk(trng_clk), .trng_out_data(trng_out_data), .trng_out_valid(trng_out_valid), \
        .trng_gated(trng_gated), .trng_startup_done(trng_startup_done), .trng_alarm(trng_alarm), \
        .trng_rst_n(), .trng_out_ready(), .trng_bus_addr(), .trng_bus_we(), .trng_bus_re(), \
        .trng_bus_wdata(), .f_ctl(CTL));
    `DRBG(u_a, gen_bits_a, busy_a, done_a, err_a, seeded_a, rr_a, az_a, out_a, ctl_a)
    `DRBG(u_b, gen_bits_b, busy_b, done_b, err_b, seeded_b, rr_b, az_b, out_b, ctl_b)
    `RESET_FIRST
    always @* if (f_cyc != 3'd4) assume (!rst_n);
    // the top's gen_bits is raw write data: equal only with req_gen (p1_eng)
    always @* assume (!req_gen || gen_bits_a == gen_bits_b);
    always @* if (f_on) begin
        tie_drbg_busy:            assert (busy_a == busy_b);
        tie_drbg_done:            assert (done_a == done_b);
        // err has no reset; the top reads it only together with done
        tie_drbg_err:             assert (!done_a || err_a == err_b);
        tie_drbg_seeded:          assert (seeded_a == seeded_b);
        tie_drbg_reseed_required: assert (rr_a == rr_b);
        tie_drbg_alarm_zeroized:  assert (az_a == az_b);
        tie_inv:                  assert (ctl_a == ctl_b);
    end
endmodule
`endif
