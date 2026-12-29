(* blackbox *)
module aes_core(clk, zeroize, start, decrypt, block_in, key_in, busy, done, block_out);
  input clk;
  input zeroize;
  input start;
  input decrypt;
  input [127:0] block_in;
  input [127:0] key_in;
  output busy;
  output done;
  output [127:0] block_out;
endmodule

(* blackbox *)
module hmac_sha256(clk, rst_n, clear, start, key_long, key, key_len, lk_valid, lk_ready, lk_data, lk_last, lk_empty, in_valid, in_ready, in_data, in_last, in_empty, mac, mac_valid, busy);
  input clk;
  input rst_n;
  input clear;
  input start;
  input key_long;
  input [255:0] key;
  input [5:0] key_len;
  input lk_valid;
  output lk_ready;
  input [7:0] lk_data;
  input lk_last;
  input lk_empty;
  input in_valid;
  output in_ready;
  input [7:0] in_data;
  input in_last;
  input in_empty;
  output [255:0] mac;
  output mac_valid;
  output busy;
endmodule

(* blackbox *)
module keyladder(clk, rst_n, zeroize, root_key, root_key_valid, cmd_derive, cmd_lock, ld_begin, cmd_slot, cmd_parent_root, cmd_parent, cmd_mask, cmd_ctx, ld_valid, ld_data, busy, done_pulse, err_pulse, err_code, slot_valid, slot_locked
, hmac_req, hmac_slot, hmac_key, aes_req, aes_dec, aes_slot, aes_key, rel_deny);
  input clk;
  input rst_n;
  input zeroize;
  input [255:0] root_key;
  input root_key_valid;
  input cmd_derive;
  input cmd_lock;
  input ld_begin;
  input [1:0] cmd_slot;
  input cmd_parent_root;
  input [1:0] cmd_parent;
  input [3:0] cmd_mask;
  input [255:0] cmd_ctx;
  input ld_valid;
  input [31:0] ld_data;
  output busy;
  output done_pulse;
  output err_pulse;
  output [3:0] err_code;
  output [3:0] slot_valid;
  output [3:0] slot_locked;
  input hmac_req;
  input [1:0] hmac_slot;
  output [255:0] hmac_key;
  input aes_req;
  input aes_dec;
  input [1:0] aes_slot;
  output [127:0] aes_key;
  output rel_deny;
endmodule

(* blackbox *)
module drbg_top #(parameter INST_WORDS = 16, parameter RESEED_WORDS = 8, parameter RESEED_INTERVAL = 65536) (clk, rst_n, sw_zeroize, req_inst, req_reseed, req_gen, gen_bits, busy, done, err, seeded, reseed_required, alarm_zeroized, blk_valid, blk_last, blk_data, trng_clk, trng_out_data, trng_out_valid, trng_gated, trng_startup_done
, trng_alarm, trng_rst_n, trng_out_ready, trng_bus_addr, trng_bus_we, trng_bus_re, trng_bus_wdata);
  input clk;
  input rst_n;
  input sw_zeroize;
  input req_inst;
  input req_reseed;
  input req_gen;
  input [10:0] gen_bits;
  output busy;
  output done;
  output [1:0] err;
  output seeded;
  output reseed_required;
  output alarm_zeroized;
  output blk_valid;
  output blk_last;
  output [127:0] blk_data;
  input trng_clk;
  input [31:0] trng_out_data;
  input trng_out_valid;
  input trng_gated;
  input trng_startup_done;
  input trng_alarm;
  output trng_rst_n;
  output trng_out_ready;
  output [3:0] trng_bus_addr;
  output trng_bus_we;
  output trng_bus_re;
  output [31:0] trng_bus_wdata;
endmodule
