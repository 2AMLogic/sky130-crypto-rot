// hmac_abstract.v -- formal-only stand-in for rtl/hmac/hmac_sha256.v (issue
// #445, source set A), both instances. Every output is an unconstrained
// per-cycle value (anyseq). Statement 1 needs the sequencer's own valid gate
// and runs over the real sequencer instead (hmac_rtl.v, sha256_abstract.v).
module hmac_sha256 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         clear,
    input  wire         start,
    input  wire         key_long,
    input  wire [255:0] key,
    input  wire [5:0]   key_len,
    input  wire         lk_valid,
    output wire         lk_ready,
    input  wire [7:0]   lk_data,
    input  wire         lk_last,
    input  wire         lk_empty,
    input  wire         in_valid,
    output wire         in_ready,
    input  wire [7:0]   in_data,
    input  wire         in_last,
    input  wire         in_empty,
    output wire [255:0] mac,
    output wire         mac_valid,
    output wire         busy
);
    (* anyseq, keep *) wire         a_lk_ready;
    (* anyseq, keep *) wire         a_in_ready;
    (* anyseq, keep *) wire [255:0] a_mac;
    (* anyseq, keep *) wire         a_mac_valid;
    (* anyseq, keep *) wire         a_busy;
    assign lk_ready  = a_lk_ready;
    assign in_ready  = a_in_ready;
    assign mac       = a_mac;
    assign mac_valid = a_mac_valid;
    assign busy      = a_busy;
endmodule

