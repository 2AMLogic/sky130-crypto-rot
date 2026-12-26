// aes_witness.v -- formal-only stand-in for rtl/aes/aes_core.v for the directed
// DRBG witness (cover_drbg and the two DRBG controls): never busy, always done,
// a block that changes with every start.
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
    assign busy = 1'b0;
    assign done = 1'b1;
    reg [31:0] n;
    initial n = 32'd0;
    always @(posedge clk) if (start) n <= n + 32'd1;
    assign block_out = {4{n ^ 32'h5a3c_c3a5}};
endmodule
