// miter.v -- P-1 at the bus (issue #488). Two copies of crypto_rot_top from the
// same reset get the same control inputs and bus accesses. Free and independent
// per copy: root_key, the data words of accepted KEY_LOAD writes, and (engines
// are the P-4 stand-ins) the ladder's PRF result, which fills derived slots,
// and the three engine result ports. The engine handshakes (f_hs) are
// assumed equal across the copies from step 4 on; tie.v checks each on the real
// module from step 4 on, and p1_reset (steps 0-3) and p1_eng (from step 4)
// below discharge what those checks assume.
module p1_miter (
    input wire clk, input wire rst_n,
    input wire cyc_i, input wire stb_i, input wire we_i,
    input wire [15:0] adr_i,
    input wire [31:0] dat_i_a, input wire [31:0] dat_i_b,
    input wire [255:0] root_key_a, input wire [255:0] root_key_b,
    input wire root_key_valid,
    input wire trng_clk, input wire [31:0] trng_out_data, input wire trng_out_valid,
    input wire trng_gated, input wire trng_startup_done, input wire trng_alarm,
    // outputs so that nothing compared is optimised away before the ties
    output wire [31:0] a_dat, output wire [31:0] b_dat
);
    wire a_ack, a_err, a_irq, b_ack, b_err, b_irq;
    wire [1023:0] a_keep, b_keep, a_slots, b_slots;
    wire [174:0]  a_eng, b_eng;
    wire [11:0]   a_hs, b_hs;
    wire [3:0]    a_rst, b_rst;
    wire [383:0]  a_keys, b_keys;
    wire [14:0]   a_ev, b_ev;
    wire [2:0]    a_drbg, b_drbg;   // {done, err} of u_drbg

`define COPY(U, DI, RK, DO, ACK, ERR, IRQ, KEEP, ENG, HS, RST, SLOTS, KEYS, EV, DRBG) \
    crypto_rot_top U ( \
        .clk(clk), .rst_n(rst_n), .cyc_i(cyc_i), .stb_i(stb_i), .we_i(we_i), \
        .adr_i(adr_i), .dat_i(DI), .dat_o(DO), .ack_o(ACK), .err_o(ERR), .irq_o(IRQ), \
        .root_key(RK), .root_key_valid(root_key_valid), .trng_clk(trng_clk), \
        .trng_out_data(trng_out_data), .trng_out_valid(trng_out_valid), \
        .trng_gated(trng_gated), .trng_startup_done(trng_startup_done), .trng_alarm(trng_alarm), \
        .trng_rst_n(), .trng_out_ready(), .trng_bus_addr(), .trng_bus_we(), .trng_bus_re(), \
        .trng_bus_wdata(), .f_keep(KEEP), .f_eng(ENG), .f_hs(HS), .f_rst(RST), .f_slots(SLOTS), .f_keys(KEYS), .f_ev(EV), .f_drbg(DRBG));

    `COPY(u_a, dat_i_a, root_key_a, a_dat, a_ack, a_err, a_irq, a_keep, a_eng, a_hs, a_rst, a_slots, a_keys, a_ev, a_drbg)
    `COPY(u_b, dat_i_b, root_key_b, b_dat, b_ack, b_err, b_irq, b_keep, b_eng, b_hs, b_rst, b_slots, b_keys, b_ev, b_drbg)

    reg [2:0] f_cyc;
    initial f_cyc = 3'd0;
    always @(posedge clk) if (f_cyc != 3'd4) f_cyc <= f_cyc + 3'd1;
    always @* if (f_cyc != 3'd4) assume (!rst_n);
    wire f_on = (f_cyc == 3'd4);

    // the handshake ties, over the interval tie.v proves them: the stand-ins'
    // outputs are independent in steps 0-3
    always @* if (f_on) assume (a_hs == b_hs);

    // drbg_top's err has no reset: it is equal only while done is high, which
    // is what tie_drbg_err checks. done itself is tied (p1.sby).
    always @* if (f_on) assume (!a_drbg[2] || a_drbg[1:0] == b_drbg[1:0]);

    // "the same bus accesses": the write data may differ ONLY on an accepted
    // write of KEY_LOAD (word address 0x4C, all 16 address bits compared)
    wire f_key_word = cyc_i & stb_i & we_i & (adr_i == 16'h004c) & a_ack;
    always @* assume (f_key_word || dat_i_a == dat_i_b);

    // The allowed key dependence (record 0009): the result windows AES_DOUT
    // 0x16-0x19, HMAC_MAC 0x28-0x2F, DRBG_OUT 0x62-0x65.
    wire f_win_low = (adr_i[6:0] >= 7'h16 && adr_i[6:0] <= 7'h19) ||
                     (adr_i[6:0] >= 7'h28 && adr_i[6:0] <= 7'h2f) ||
                     (adr_i[6:0] >= 7'h62 && adr_i[6:0] <= 7'h65);
    // a read of a window
    wire f_win_read = cyc_i & stb_i & !we_i & (adr_i[15:7] == 9'd0) & f_win_low;
    // no access selected: dat_o is the read mux for adr_i[6:0], so it shows the
    // window word although nothing is transferred
    wire f_win_idle = !(cyc_i & stb_i) & f_win_low;

`ifndef P1_COVER
    always @* if (f_on) begin
`ifdef P1_STRICT
        // the exception as issue #488 words it, reads only: does NOT hold
        p1_dat:   assert (f_win_read || a_dat == b_dat);
`else
        p1_dat:   assert (f_win_read || f_win_idle || a_dat == b_dat);
`endif
        p1_ack:   assert (a_ack == b_ack);
        p1_err:   assert (a_err == b_err);
        p1_irq:   assert (a_irq == b_irq);
        p1_state: assert (a_keep == b_keep);
        p1_eng:   assert (a_eng == b_eng);
    end
    // what the tie checks assume of this boundary: every engine in reset or
    // zeroize in steps 0-3, equal control inputs from step 4 (p1_eng above)
    always @* if (!f_on) p1_reset: assert (&a_rst && &b_rst);
`else
    // Non-vacuity. f_ev = {slot valids, load commit, ladder state, par_root, dst, kl_zr, aes_start,
    // hmac_start, accepted KDF_CTRL write}
    wire [2:0] f_st   = a_ev[9:7];
    wire       f_proot = a_ev[6];
    wire [1:0] f_dst  = a_ev[5:4];
    wire       f_zr = a_ev[3], f_aes_go = a_ev[2], f_hmac_go = a_ev[1];
    wire [3:0] f_valid  = a_ev[14:11];
    wire       f_commit = a_ev[10];  // the eighth key word is being written
    // how each valid slot got its value: from the root, or loaded by software
    reg [3:0] f_root, f_load;
    initial {f_root, f_load} = 8'd0;
    reg [2:0] f_st_d;
    always @(posedge clk) begin
        f_st_d <= f_st;
        if (!rst_n || f_zr) begin f_root <= 4'd0; f_load <= 4'd0; end
        else begin
            // an invalid slot holds no completed value (load begun or aborted)
            f_root <= f_root & f_valid; f_load <= f_load & f_valid;
            // S_WAIT (3) -> S_CLR (4): a derivation wrote slot dst
            if (f_st == 3'd4 && f_st_d == 3'd3) begin f_root[f_dst] <= f_proot; f_load[f_dst] <= 1'b0; end
            // zeroize also leaves S_LOAD, so completion is the commit itself
            if (f_commit) begin f_load[f_dst] <= 1'b1; f_root[f_dst] <= 1'b0; end
        end
    end
    wire [3:0] f_diff = {a_slots[1023:768] != b_slots[1023:768], a_slots[767:512] != b_slots[767:512],
                         a_slots[511:256] != b_slots[511:256],  a_slots[255:0] != b_slots[255:0]};
    wire f_aes_kd  = a_keys[383:256] != b_keys[383:256];
    wire f_hmac_kd = a_keys[255:0] != b_keys[255:0];
    reg f_aes_ran, f_hmac_ran;
    initial {f_aes_ran, f_hmac_ran} = 2'd0;
    always @(posedge clk) begin
        if (!rst_n || f_zr) begin f_aes_ran <= 1'b0; f_hmac_ran <= 1'b0; end
        else begin
            if (f_aes_go && f_aes_kd) f_aes_ran <= 1'b1;
            if (f_hmac_go && f_hmac_kd) f_hmac_ran <= 1'b1;
        end
    end
`ifndef P1_WITNESS
    always @(posedge clk) if (f_on && rst_n) begin
        cov_loaded_slot_differs: cover (|(f_load & f_valid & f_diff));
        // the key port differs on the cycle the engine samples it
        cov_aes_start_differs:   cover (f_aes_go && f_aes_kd);
        cov_hmac_start_differs:  cover (f_hmac_go && f_hmac_kd);
        cov_aes_window_read:     cover (f_aes_ran && f_win_read && a_ack && adr_i[6:0] == 7'h16 && a_dat != b_dat);
        cov_hmac_window_read:    cover (f_hmac_ran && f_win_read && a_ack && adr_i[6:0] == 7'h28 && a_dat != b_dat);
        cov_drbg_window_read:    cover (f_win_read && a_ack && adr_i[6:0] == 7'h62 && a_dat != b_dat);
    end
`else
    // A derivation takes about 60 cycles, too deep to search with a free bus:
    // the bus is fixed here (engines and key values stay free). Derive slot 0
    // from the root with mask AES-enc | HMAC, then START both engines on it.
    reg [6:0] f_n;
    initial f_n = 7'd0;
    always @(posedge clk) if (rst_n && f_n != 7'h7f) f_n <= f_n + 7'd1;
    reg        s_stb;
    reg [15:0] s_adr;
    reg [31:0] s_dat;
    always @* begin
        s_stb = 1'b1; s_adr = 16'h0; s_dat = 32'h0;
        if (f_n == 7'd4)       begin s_adr = 16'h40; s_dat = 32'h0005_0101; end
        else if (f_n == 7'd70) begin s_adr = 16'h10; s_dat = 32'h1; end
        else if (f_n == 7'd74) begin s_adr = 16'h20; s_dat = 32'h1; end
        else                   s_stb = 1'b0;
        assume (cyc_i == s_stb && stb_i == s_stb && we_i == s_stb);
        assume (adr_i == s_adr && dat_i_a == s_dat);
        assume (!trng_alarm);
        if (f_cyc == 3'd4) assume (rst_n);
    end
    always @(posedge clk) if (f_on && rst_n) begin
        cov_root_slot_differs: cover (|(f_root & f_valid & f_diff));
        cov_root_aes_start:    cover (f_root[0] && f_aes_go && f_aes_kd);
        cov_root_hmac_start:   cover (f_root[0] && f_hmac_go && f_hmac_kd);
    end
`endif
`endif
endmodule
