// sha256_abstract.v -- formal-only stand-in for rtl/sha256/sha256_core.v
// (issue #445, source set R). The HMAC sequencer around it is the real
// rtl/hmac/hmac_sha256.v; the compression function is not modelled: every
// output is an unconstrained per-cycle value (anyseq), which includes every
// behaviour of the real core. The properties over this set are therefore about
// the sequencer's control (mac_v, busy), not about the digest value.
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
    (* anyseq, keep *) wire         a_in_ready;
    (* anyseq, keep *) wire         a_digest_valid;
    (* anyseq, keep *) wire [255:0] a_digest;
    assign in_ready = a_in_ready;
    assign digest = a_digest;
    assign digest_valid = a_digest_valid;
endmodule
