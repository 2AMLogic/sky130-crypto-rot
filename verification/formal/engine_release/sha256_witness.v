// sha256_witness.v -- formal-only stand-in for rtl/sha256/sha256_core.v for the
// directed HMAC witness (cover_hmac): always ready, a fixed nonzero digest.
module sha256_core (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         scrub,
    input  wire         in_valid,
    output wire         in_ready,
    input  wire [7:0]   in_data,
    input  wire         in_last,
    input  wire         in_empty,
    output wire [255:0] digest,
    output wire         digest_valid
);
    assign in_ready = 1'b1;
    assign digest = {8{32'ha5c3_0f1e}};
    assign digest_valid = 1'b1;
endmodule
