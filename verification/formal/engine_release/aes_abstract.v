// aes_abstract.v -- formal-only stand-in for rtl/aes/aes_core.v (issue #445,
// source set A). Every output is an unconstrained per-cycle value (anyseq): any
// behaviour of the real core is a behaviour of this one, so a property proven
// over it holds for every engine behaviour. Statement 1 needs the core's own
// valid gate and runs over the real control instead (aes_shell.v).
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

