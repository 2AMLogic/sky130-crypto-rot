// trng_if_shell.v -- formal-only stand-in for rtl/trng_if/trng_if.v (issue
// #445, source set D). The zeroize path is the real one, line for line (gen.py
// refuses to stage if those lines change in the RTL); the seed, its handshake,
// the alarm report and the sibling pins are free every cycle.
module trng_if #(
    parameter INST_WORDS = 16, parameter RESEED_WORDS = 8
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         sw_zeroize,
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
    input  wire         seed_req,
    input  wire         seed_reseed,
    input  wire         seed_release,
    output wire         seed_ready,
    output wire [32*((INST_WORDS > RESEED_WORDS) ? INST_WORDS : RESEED_WORDS)-1:0] seed,
    output wire         zeroize,
    output wire         alarm_zeroized
);
    reg rs1, rs2;
    always @(posedge clk or negedge rst_n)
        if (!rst_n) begin rs1 <= 1'b0; rs2 <= 1'b0; end
        else        begin rs1 <= 1'b1; rs2 <= rs1;  end

    reg a1, a2;
    always @(posedge clk) begin a1 <= trng_alarm; a2 <= a1; end

    reg zr_q, zr_d1;
    always @(posedge clk or negedge rst_n)
        if (!rst_n) begin zr_q <= 1'b1; zr_d1 <= 1'b1; end
        else        begin zr_q <= ~rs2 | a2 | sw_zeroize; zr_d1 <= zr_q; end
    assign zeroize = zr_q;

    (* anyseq, keep *) wire a_ready, a_alarm_zeroized, a_rst_n, a_out_ready, a_we, a_re;
    (* anyseq, keep *) wire [3:0]  a_addr;
    (* anyseq, keep *) wire [31:0] a_wdata;
    (* anyseq, keep *) wire [32*((INST_WORDS > RESEED_WORDS) ? INST_WORDS : RESEED_WORDS)-1:0] a_seed;
`ifdef P4_WITNESS
    assign seed_ready = 1'b1;
    assign seed = 0;
`else
    assign seed_ready = a_ready;
    assign seed = a_seed;
`endif
    assign alarm_zeroized = a_alarm_zeroized;
    assign trng_rst_n = a_rst_n;
    assign trng_out_ready = a_out_ready;
    assign trng_bus_we = a_we;
    assign trng_bus_re = a_re;
    assign trng_bus_addr = a_addr;
    assign trng_bus_wdata = a_wdata;
endmodule
