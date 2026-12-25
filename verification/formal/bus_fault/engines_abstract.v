// engines_abstract.v -- formal-only stand-ins for rtl/aes/aes_core.v and
// rtl/drbg/drbg_top.v (issue #444). Every output is an unconstrained per-cycle
// value (anyseq): any busy/done/err/data behaviour of the real blocks is a
// behaviour of these. hmac_sha256 uses ../keyladder/hmac_abstract.v.
module aes_core (
    input  wire         clk,
    input  wire         zeroize,
    input  wire         start,
    input  wire         decrypt,
    input  wire [127:0] block_in,
    input  wire [127:0] key_in,
    output wire         busy,
    output wire         done,
    output wire [127:0] block_out
);
    (* anyseq, keep *) wire         a_busy;
    (* anyseq, keep *) wire         a_done;
    (* anyseq, keep *) wire [127:0] a_block_out;
    assign busy = a_busy;
    assign done = a_done;
    assign block_out = a_block_out;
endmodule

module drbg_top #(
    parameter INST_WORDS = 16, parameter RESEED_WORDS = 8,
    parameter RESEED_INTERVAL = 65536
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         sw_zeroize,
    input  wire         req_inst,
    input  wire         req_reseed,
    input  wire         req_gen,
    input  wire [10:0]  gen_bits,
    output wire         busy,
    output wire         done,
    output wire [1:0]   err,
    output wire         seeded,
    output wire         reseed_required,
    output wire         alarm_zeroized,
    output wire         blk_valid,
    output wire         blk_last,
    output wire [127:0] blk_data,
    input  wire         trng_clk,
    input  wire [31:0]  trng_out_data,
    input  wire         trng_out_valid,
    input  wire         trng_gated,
    input  wire         trng_startup_done,
    input  wire         trng_alarm,
    output wire         trng_rst_n,
    output wire         trng_out_ready,
    output wire [3:0]   trng_bus_addr,
    output wire         trng_bus_we,
    output wire         trng_bus_re,
    output wire [31:0]  trng_bus_wdata,
    // observation only (statement 2): the command inputs of the DRBG
    output wire [13:0]  f_in
);
    assign f_in = {req_inst, req_reseed, req_gen, (req_gen ? gen_bits : 11'd0)};
    (* anyseq, keep *) wire         a_busy, a_done, a_seeded, a_reseed_required,
                                    a_alarm_zeroized, a_blk_valid, a_blk_last;
    (* anyseq, keep *) wire [1:0]   a_err;
    (* anyseq, keep *) wire [127:0] a_blk_data;
    (* anyseq, keep *) wire         a_trng_rst_n, a_trng_out_ready, a_trng_bus_we, a_trng_bus_re;
    (* anyseq, keep *) wire [3:0]   a_trng_bus_addr;
    (* anyseq, keep *) wire [31:0]  a_trng_bus_wdata;
    assign busy = a_busy;
    assign done = a_done;
    assign err = a_err;
    assign seeded = a_seeded;
    assign reseed_required = a_reseed_required;
    assign alarm_zeroized = a_alarm_zeroized;
    assign blk_valid = a_blk_valid;
    assign blk_last = a_blk_last;
    assign blk_data = a_blk_data;
    assign trng_rst_n = a_trng_rst_n;
    assign trng_out_ready = a_trng_out_ready;
    assign trng_bus_addr = a_trng_bus_addr;
    assign trng_bus_we = a_trng_bus_we;
    assign trng_bus_re = a_trng_bus_re;
    assign trng_bus_wdata = a_trng_bus_wdata;
endmodule
