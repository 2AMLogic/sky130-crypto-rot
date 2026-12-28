// props.vh -- P-11 (issue #444). `included by gen.py into a scratch copy of
// rtl/crypto_rot_top.v, just before `endmodule`. Nothing here is synthesized.
//
// The reference monitor is NOT copied from the RTL's cls1..cls4 / fault_q /
// escalate_now expressions:
//   * which address is defined, read-only, write-only and how it is gated comes
//     from ref_decode.vh, generated from the table in decision record 0009;
//   * the gate conditions are 0009 "Gate meanings", over engine busy/ready
//     outputs, the previous accepted START, the message serializer (ser_q)
//     and the ladder's own key-load state (f_loading = keyladder state S_LOAD);
//   * an "operation" has the span fixed by record 0013: an engine busy,
//     a key-load sequence open, or an HMAC message word being serialized.
// DUT names are used only for what is observed (outputs, fault_cls_q,
// zcause_q, state_q, the zeroize nets) and for the serializer and ladder state.

    wire       ref_sel = cyc_i & stb_i;
    wire       ref_wr  = ref_sel & we_i;
    wire       ref_rd  = ref_sel & ~we_i;
    wire       ref_hi  = |adr_i[15:7];
    wire [6:0] ref_a   = adr_i[6:0];
`include "ref_decode.vh"

    // An accepted START is pending for the next cycle unless zeroize
    // overrides it at the accepting edge.
    wire ref_start = ref_wr & ~ref_hi & ack_o & dat_i[0] & ~zr;
    reg ref_aes_pending, ref_hmac_pending;
    always @(posedge clk or negedge rst_n)
        if (!rst_n) begin
            ref_aes_pending  <= 1'b0;
            ref_hmac_pending <= 1'b0;
        end else begin
            ref_aes_pending  <= ref_start & (ref_a == REF_AES_CTRL);
            ref_hmac_pending <= ref_start & (ref_a == REF_HMAC_CTRL);
        end

    // 0009 exempts CLEAR with START clear regardless of SLOT.
    wire ref_clear_only = (ref_a == REF_HMAC_CTRL) & dat_i[1] & ~dat_i[0];

    // ref_g_aes includes every AES_DIN word, so a write while AES is busy is
    // class 3 like an AES_CTRL one (0009 table; the F1 fix, #449).
    wire ref_c1 = ref_sel & (ref_hi | ~ref_defined);
    wire ref_c2 = ref_wr & ~ref_hi & ref_ro;
    wire ref_c3 = ref_wr & ~ref_hi &
                  ( (ref_g_aes  & aes_busy)
                  | (ref_g_aes_ctrl & (aes_busy | ref_aes_pending))
                  | (ref_g_hmac & (hmac_busy | ref_hmac_pending) & ~ref_clear_only)
                  | (ref_g_feed & (ser_q | ~hmac_in_ready))
                  | (ref_g_kdf  & kdf_busy)
                  | (ref_g_load & ~f_loading)
                  | (ref_g_drbg & drbg_busy));
    wire ref_c4 = ref_rd & ~ref_hi & ref_wo;
    wire ref_viol = ref_c1 | ref_c2 | ref_c3 | ref_c4;

    // the operation span of 0013, edges included: no engine busy, no load
    // open and nothing serializing means no operation, in the cycle of a
    // command write as in the first cycle after one
    wire ref_op = aes_busy | hmac_busy | kdf_busy | drbg_busy | f_loading | ser_q;
    reg  ref_seen;    // a violation was already refused in the current operation
    wire ref_second = ref_viol & ref_seen & ref_op;
    wire ref_inload = ref_viol & f_loading;
    wire ref_esc    = ref_second | ref_inload;
    initial ref_seen = 1'b0;
    always @(posedge clk)
        // the count also restarts when the block is observed to escalate: the
        // operation the earlier violation belonged to is being zeroized
        if (!rst_n || ref_esc || escalate_now || !ref_op) ref_seen <= 1'b0;
        else if (ref_viol)                ref_seen <= 1'b1;

    // accepted software ZEROIZE, from 0009 (CTRL bit 0)
    wire ref_sw_zeroize = ack_o & we_i & ~ref_hi & (ref_a == REF_CTRL) & dat_i[0];

    // reset: held for the first four cycles (the unreset pin mirrors and data
    // registers are then defined), free afterwards
    reg [2:0] f_cyc;
    initial f_cyc = 3'd0;
    always @(posedge clk) if (f_cyc != 3'd4) f_cyc <= f_cyc + 3'd1;
    always @* if (f_cyc != 3'd4) assume (!rst_n);

    reg f_past;               // the previous cycle exists and was out of reset
    initial f_past = 1'b0;
    always @(posedge clk) f_past <= rst_n;
    wire f_step = f_past & rst_n;

    // helper invariant (asserted in every task that relies on it, so it is
    // itself checked, not assumed)
    wire f_inv_load = !rst_n || (f_loading == (load_seq_q && kdf_busy));

`ifdef P11_1
    // Statement 1: a refused access returns zero data and err_o, never ack_o,
    // and sets the matching FAULT_CLS bit.
    always @* if (rst_n && ref_viol) begin
        p11_1_refused_err:   assert (err_o);
        p11_1_refused_noack: assert (!ack_o);
        p11_1_refused_zero:  assert (dat_o == 32'd0);
    end
    // ...and nothing else is refused (so the monitor and the block agree on
    // what a violation is, which statements 3-5 rely on): the CLEAR exemption
    // included, an abort the block must accept while HMAC is busy.
    always @* if (rst_n && err_o) p11_1_only_violations: assert (ref_viol);
    always @(posedge clk) if (f_step) begin
        if ($past(ref_c1)) p11_1_fault_cls1: assert (fault_cls_q[0]);
        if ($past(ref_c2)) p11_1_fault_cls2: assert (fault_cls_q[1]);
        if ($past(ref_c3)) p11_1_fault_cls3: assert (fault_cls_q[2]);
        if ($past(ref_c4)) p11_1_fault_cls4: assert (fault_cls_q[3]);
    end
`ifndef P11_NO_INV
    always @* p11_1_inv_load: assert (f_inv_load);
`endif
`endif

`ifdef P11_ESC
    // Statements 3 and 4: the required escalation holds the zeroize level for
    // three cycles and moves STATE to FAULT_ZEROIZED.
    wire f_trig = `P11_ESC_TRIGGER;
    reg h1, h2, h3;           // a required escalation 1, 2, 3 cycles ago
    initial {h1, h2, h3} = 3'd0;
    always @(posedge clk)
        if (!rst_n) {h1, h2, h3} <= 3'd0;
        else        {h1, h2, h3} <= {f_trig, h1, h2};
    always @* if (rst_n && (h1 || h2 || h3)) begin
        p11_esc_zr:        assert (zr);
        p11_esc_zr_ladder: assert (kl_zr);
        p11_esc_zr_hmac:   assert (hmac_clear);
    end
    // exceptions: a pending DRBG alarm has priority (ALARM_ZEROIZED) in the
    // three operating states, and the RESET state ignores the escalation
    always @(posedge clk) if (f_step && $past(f_trig) && $past(state_q) != 3'd0) begin
        p11_esc_state: assert (state_q ==
            (($past(drbg_alarm_zeroized) && ($past(state_q) == 3'd1 ||
              $past(state_q) == 3'd2 || $past(state_q) == 3'd3)) ? 3'd4 : 3'd5));
        p11_esc_zcause: assert (zcause_q[2]);
    end
`ifndef P11_NO_INV
    // induction strengthening
    always @* begin
        p11_esc_inv_load: assert (f_inv_load);
        p11_esc_inv_seen: assert (!(rst_n && ref_seen) || fault_q);
        p11_esc_inv_h1:   assert (!(rst_n && h1) || zrun_q == 2'd3);
        p11_esc_inv_h2:   assert (!(rst_n && h2) || zrun_q >= 2'd2);
        p11_esc_inv_h3:   assert (!(rst_n && h3) || zrun_q >= 2'd1);
    end
`endif
`endif

`ifdef P11_5
    // Statement 5: a single violation outside a key load does not zeroize,
    // for every master: back-to-back accesses included, and a violation in
    // the first cycle after an operation in which one was already refused
    // (ref_seen & ~ref_op is that cycle). No assumption is placed on stb_i.
    wire f_single = ref_viol & ~f_loading & ~(ref_seen & ref_op);
    always @(posedge clk) if (f_step && $past(f_single)) begin
        p11_5_no_reload: assert (zrun_q == ($past(zrun_q) == 2'd0 ? 2'd0 : $past(zrun_q) - 2'd1));
        p11_5_no_zcause: assert (!zcause_q[2] || $past(zcause_q[2]));
        p11_5_no_fault_z: assert (state_q != 3'd5 || $past(state_q) == 3'd5);
    end
`ifndef P11_NO_INV
    // induction strengthening: the block's window flag and the monitor's
    // count agree, so the block escalates exactly when the monitor requires
    always @* if (rst_n) begin
        p11_5_inv_load: assert (f_inv_load);
        p11_5_inv_seen: assert (!ref_seen || fault_q);
        p11_5_inv_fault: assert (!fault_q || ref_seen);
    end
`endif
`endif

`ifdef P11_6
    // Statement 6: FAULT_ZEROIZED is left only by a software ZEROIZE or reset.
    always @(posedge clk) if (f_step && $past(state_q) == 3'd5 && !$past(ref_sw_zeroize))
        p11_6_sticky: assert (state_q == 3'd5);
`endif

`ifdef P11_COVER
    reg f_was_fault;
    initial f_was_fault = 1'b0;
    always @(posedge clk)
        if (!rst_n) f_was_fault <= 1'b0;
        else if (state_q == 3'd5) f_was_fault <= 1'b1;
    always @(posedge clk) if (f_step) begin
        cov_class1: cover ($past(ref_c1) && fault_cls_q[0]);
        cov_class2: cover ($past(ref_c2) && fault_cls_q[1]);
        cov_class3: cover ($past(ref_c3) && fault_cls_q[2]);
        cov_class4: cover ($past(ref_c4) && fault_cls_q[3]);
        cov_esc_second: cover ($past(ref_second && !ref_inload) && state_q == 3'd5);
        cov_esc_load:   cover ($past(ref_inload && !ref_seen) && state_q == 3'd5);
        cov_recovery:   cover (f_was_fault && state_q == 3'd1);
        cov_single_no_zeroize: cover ($past(ref_viol, 2) && !zr && !zcause_q[2] && state_q == 3'd1);
        // CLEAR with SLOT set is the same abort (0013)
        cov_clear_slot_exempt: cover ($past(ack_o && we_i && adr_i == 16'h0020 && dat_i[1:0] == 2'b10 && dat_i[5:4] != 2'd0 && hmac_busy));
        cov_aes_din_busy: cover ($past(err_o && we_i && adr_i == 16'h0012 && aes_busy) && fault_cls_q[2]);
        // the trailing edge of 0013: a violation in the first cycle after an
        // operation that already had one is a first violation
        cov_after_op_no_zeroize: cover ($past(ref_viol && ref_seen && !ref_op) && !zr && !zcause_q[2]);
        cov_aes_pending: cover ($past(ref_c3 && ref_g_aes_ctrl && ref_aes_pending &&
                                      !aes_busy && dat_i[0] && err_o) && fault_cls_q[2]);
        cov_hmac_pending: cover ($past(ref_c3 && ref_g_hmac && ref_hmac_pending &&
                                       !hmac_busy && dat_i[0] && err_o) && fault_cls_q[2]);
        cov_clear_busy: cover ($past(ref_wr && !ref_hi && ref_clear_only && hmac_busy && ack_o));
        cov_clear_pending: cover ($past(ref_wr && !ref_hi && ref_clear_only && ref_hmac_pending &&
                                        !hmac_busy && dat_i[5:4] != 2'd0 && ack_o));
    end
`endif
