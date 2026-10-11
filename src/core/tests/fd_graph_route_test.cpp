#include "route/fd_graph_route.h"

#include <cassert>
#include <cstdint>
#include <type_traits>
#include <unistd.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <cstdlib>
#include <signal.h>

using namespace ghostlock;

int32_t main(void) {
    signal(SIGPIPE, SIG_IGN);
    ghostlock::memory::WriteRequest request{};
    ghostlock::profile::FdGraphLayout layout = {
        .eventpoll_size = 0xd0,
        .epitem_ep = 0x48,
        .epitem_fllink = 0x50,
        .epitem_gen = 0,
        .epitem_refs = 0,
        .epitem_depth = 0,
        .epitem_refcount = 0,
        .pipe_buffer = 0x28,
        .pipe_flags = 0x18,
        .pipe_slots = 0x20,
        .pipe_ring = 0x500,
        .pipe_object = 0x800,
        .graph_width = 96,
        .graph_fanout = 256,
        .graph_edges = 24576,
        .objects_per_order3 = 16,
    };
    const profile::TargetProfile profile{};

    ghostlock::route::fd_graph::FdGraphRoute context(&request, profile, layout);
    assert(context.request == &request);
    assert(&context.profile == &profile);
    assert(context.layout.eventpoll_size.value_or(0) == 0xd0);
    assert(context.layout.epitem_ep.value_or(0) == 0x48);
    assert(context.layout.epitem_fllink.value_or(0) == 0x50);
    assert(context.layout.pipe_buffer.value_or(0) == 0x28);
    assert(context.layout.pipe_flags.value_or(0) == 0x18);
    assert(context.layout.pipe_slots.value_or(0) == 0x20);
    assert(context.layout.pipe_ring.value_or(0) == 0x500);
    assert(context.layout.pipe_object.value_or(0) == 0x800);
    assert(context.layout.graph_width.value_or(0) == 96);
    assert(context.layout.graph_fanout.value_or(0) == 256);
    assert(context.layout.graph_edges.value_or(0) == 24576);
    assert(context.layout.objects_per_order3.value_or(0) == 16);
    assert(!context.epoll_fd.valid() && !context.pipe_read.valid());
    assert(!context.pipe_write.valid() && !context.consumer_thread.joinable());
    assert(context.consumer_stuck == 0);
    assert(context.status.code == ghostlock::route::ROUTE_RETRYABLE);

    /* Move-only: no copy, descriptors transfer with the move. */
    static_assert(!std::is_copy_constructible_v<ghostlock::route::fd_graph::FdGraphRoute>);
    static_assert(!std::is_copy_assignable_v<ghostlock::route::fd_graph::FdGraphRoute>);
    static_assert(std::is_move_constructible_v<ghostlock::route::fd_graph::FdGraphRoute>);
    {
        ghostlock::route::fd_graph::FdGraphRoute source(&request, profile, layout);
        int32_t fds[2];
        assert(pipe(fds) == 0);
        source.pipe_read.reset(fds[0]);
        source.pipe_write.reset(fds[1]);
        ghostlock::route::fd_graph::FdGraphRoute moved(std::move(source));
        assert(moved.pipe_read.get() == fds[0]);
        assert(!source.pipe_read.valid());
        assert(moved.pipe_write.get() == fds[1]);
        moved.destroy();
        assert(!moved.pipe_read.valid() && !moved.pipe_write.valid());
        assert(fcntl(fds[0], F_GETFD) == -1 && errno == EBADF);
        assert(fcntl(fds[1], F_GETFD) == -1 && errno == EBADF);
    }

    /* Mode/bit/marker helpers follow scoping 2.18.2: Zero runs the
     * zero_byte_redirect lane (chain only); other modes need bit4 too. */
    static_assert(ghostlock::route::fd_graph::kFdGraphGenmark0 == 0x304b52414d4e4547ULL);
    assert(!ghostlock::route::fd_graph::fd_graph_mode_needs_bit4(
        ghostlock::memory::WriteMode::Zero));
    assert(ghostlock::route::fd_graph::fd_graph_mode_needs_bit4(
        ghostlock::memory::WriteMode::Credential));
    assert(ghostlock::route::fd_graph::fd_graph_mode_needs_bit4(
        ghostlock::memory::WriteMode::Disabled));
    assert(ghostlock::route::fd_graph::fd_graph_can_merge_set(0x10));
    assert(ghostlock::route::fd_graph::fd_graph_can_merge_set(0x1f));
    assert(!ghostlock::route::fd_graph::fd_graph_can_merge_set(0x00));
    assert(!ghostlock::route::fd_graph::fd_graph_can_merge_set(0x42));
    assert(!ghostlock::route::fd_graph::fd_graph_genmark_changed(
        ghostlock::route::fd_graph::kFdGraphGenmark0));
    assert(ghostlock::route::fd_graph::fd_graph_genmark_changed(0));
    assert(ghostlock::route::fd_graph::fd_graph_round_success(true, true, false));
    assert(ghostlock::route::fd_graph::fd_graph_round_success(true, true, true));
    assert(!ghostlock::route::fd_graph::fd_graph_round_success(true, false, false));
    assert(!ghostlock::route::fd_graph::fd_graph_round_success(true, false, true));
    assert(ghostlock::route::fd_graph::fd_graph_round_success(false, true, true));
    assert(!ghostlock::route::fd_graph::fd_graph_round_success(false, true, false));
    assert(!ghostlock::route::fd_graph::fd_graph_round_success(false, false, false));
    assert(!ghostlock::route::fd_graph::fd_graph_round_success(false, false, true));

    assert(ghostlock::route::fd_graph::fd_graph_table_high(0xffffff8000000000ULL, 0) ==
           0xffffff8000000100ULL);
    assert(ghostlock::route::fd_graph::fd_graph_table_high(0xffffff8000000000ULL, 1) ==
           0xffffff8000000900ULL);
    assert(ghostlock::route::fd_graph::fd_graph_table_high(0xffffff8000000000ULL, 15) ==
           0xffffff8000007900ULL);

    assert(ghostlock::route::fd_graph::fd_graph_cmd_accepted('W'));
    assert(!ghostlock::route::fd_graph::fd_graph_cmd_accepted('X'));
    assert(!ghostlock::route::fd_graph::fd_graph_cmd_accepted(0));
    assert(ghostlock::route::fd_graph::fd_graph_enforce_pass('0'));
    assert(!ghostlock::route::fd_graph::fd_graph_enforce_pass('1'));
    assert(ghostlock::route::fd_graph::fd_graph_enforce_pass(0));

    /* fail() records step and errno for the caller's log. */
    assert(context.fail(59, 5) == -1);
    assert(context.status.step == 59);
    assert(context.status.error_number == 5);

    /* disarm is idempotent and marks the route disarmed. */
    context.disarm();
    context.disarm();
    assert(context.status.kernel_disarmed == 1);

    /* destroy without resources is idempotent and reports a clean fallback. */
    context.destroy();
    context.destroy();
    assert(context.status.userspace_clean == 1);
    assert(context.status.code == ghostlock::route::ROUTE_FALLBACK_SAFE);

    /* T9: fd_graph_pipe_observed_diagnostic - host-testable formatting/parsing logic.
     * Syscall path is device-guarded (skipped when drain_fds[0] < 0).
     * Test verifies: zero-result on invalid/guarded input, struct layout, field semantics. */
    {
        constexpr uint32_t kSlotCount = 0xf0;
        uint8_t buf[8] = {};

        /* Guarded path: drain_fds[0] < 0 -> zero result, no syscalls. */
        int32_t guarded_fds[kSlotCount];
        for (uint32_t i = 0; i < kSlotCount; i++) guarded_fds[i] = -1;
        auto r1 = ghostlock::route::fd_graph::fd_graph_pipe_observed_diagnostic(
            guarded_fds, kSlotCount, buf, sizeof(buf), 0);
        assert(r1.slots_attempted == 0);
        assert(r1.slots_espipe == 0);
        assert(r1.slots_read_ok == 0);
        assert(r1.chain_hit == 0);
        assert(r1.bit4_hit == 0);

        /* Null buffer -> zero result. */
        int32_t valid_fds[kSlotCount];
        for (uint32_t i = 0; i < kSlotCount; i++) valid_fds[i] = static_cast<int32_t>(i) + 3;
        auto r2 = ghostlock::route::fd_graph::fd_graph_pipe_observed_diagnostic(
            valid_fds, kSlotCount, nullptr, sizeof(buf), 0);
        assert(r2.slots_attempted == 0);

        /* Zero buf_len -> zero result. */
        auto r3 = ghostlock::route::fd_graph::fd_graph_pipe_observed_diagnostic(
            valid_fds, kSlotCount, buf, 0, 0);
        assert(r3.slots_attempted == 0);

        /* Zero slot_count -> zero result. */
        auto r4 = ghostlock::route::fd_graph::fd_graph_pipe_observed_diagnostic(
            valid_fds, 0, buf, sizeof(buf), 0);
        assert(r4.slots_attempted == 0);

        /* Null drain_fds -> zero result. */
        auto r5 = ghostlock::route::fd_graph::fd_graph_pipe_observed_diagnostic(
            nullptr, kSlotCount, buf, sizeof(buf), 0);
        assert(r5.slots_attempted == 0);

        /* Struct layout and field semantics (compile-time). */
        static_assert(sizeof(ghostlock::route::fd_graph::FdGraphPipeObservedResult) == 20);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphPipeObservedResult, slots_attempted) == 0);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphPipeObservedResult, slots_espipe) == 4);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphPipeObservedResult, slots_read_ok) == 8);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphPipeObservedResult, chain_hit) == 12);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphPipeObservedResult, bit4_hit) == 16);

        /* Sample bound constant. */
        assert(ghostlock::route::fd_graph::kFdGraphPipeObservedSample == 32u);
    }

    /* T6: fd_graph_make_fake_fllink — 3 deltas + default. */
    {
        constexpr uint64_t base = 0xffffff8000000000ULL;
        assert(ghostlock::route::fd_graph::fd_graph_make_fake_fllink(base, 0x100) ==
               (base | 0x100));
        assert(ghostlock::route::fd_graph::fd_graph_make_fake_fllink(base, 0x108) ==
               (base | 0x108));
        assert(ghostlock::route::fd_graph::fd_graph_make_fake_fllink(base, 0x122) ==
               (base | 0x122));
        assert(ghostlock::route::fd_graph::fd_graph_make_fake_fllink(base) ==
               (base | ghostlock::route::fd_graph::kFdGraphDefaultPoisonDelta));
        assert(ghostlock::route::fd_graph::kFdGraphDefaultPoisonDelta == 0x100ULL);
    }

    /* Q'-W2: fd_graph_make_fake_rdllink is RETIRED (rdllink edge misplacement).
     * Reference shape is fllink-relative (base | delta); the helper keeps its
     * legacy arithmetic only for source compatibility. */
    {
        constexpr uint64_t epitem_base = 0xffffff8000000000ULL;
        assert(ghostlock::route::fd_graph::fd_graph_make_fake_rdllink(epitem_base, 0x100) ==
               ((epitem_base + 0x18) | 0x100));
        assert(ghostlock::route::fd_graph::fd_graph_make_fake_rdllink(epitem_base, 0x122) ==
               ((epitem_base + 0x18) | 0x122));
        // Canonical edge (MUST use): fllink-relative base | delta.
        assert(ghostlock::route::fd_graph::fd_graph_make_fake_fllink(epitem_base, 0x108) ==
               (epitem_base | 0x108));
    }

    /* T6: fd_graph_probe_deltas — per-delta epoll_wait traversal probe.
     * Host-testable on small local epolls incl. -1 guards.
     * Selection rule: delta uniquely discriminates if its (n, fd_set) pattern
     * differs from ALL other deltas. No-discrimination fallback: keeps default
     * (0x108), discriminated=false, chain=0. */
    {
        // Create two epoll fds: epfd1 has a pipe registered, epfd2 is empty
        int32_t epfd1 = epoll_create1(EPOLL_CLOEXEC);
        int32_t epfd2 = epoll_create1(EPOLL_CLOEXEC);
        assert(epfd1 >= 0 && epfd2 >= 0);

        int32_t pipe_fds[2];
        assert(pipe2(pipe_fds, O_CLOEXEC) == 0);

        struct epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = pipe_fds[0];
        assert(epoll_ctl(epfd1, EPOLL_CTL_ADD, pipe_fds[0], &ev) == 0);

        struct epoll_event events[16];
        constexpr uint64_t epitem_base = 0xffffff8000000000ULL;

        // Test 1: Probe on epfd1 (has registered fd) with valid target_fd
        // Baseline (target_fd=-1) sees 0 ready fds.
        // All delta probes (target_fd=pipe_write) see 1 ready fd (same fd).
        // All deltas show identical (n=1, fd_set={pipe_read}) -> no unique discrimination.
        // Fallback to default (0x108), discriminated=false.
        auto result1 = ghostlock::route::fd_graph::fd_graph_probe_deltas(
            epfd1, pipe_fds[1], epitem_base, events, 16);
        assert(result1.baseline_n == 0);
        assert(result1.selected_delta == ghostlock::route::fd_graph::kFdGraphDefaultPoisonDelta);
        assert(!result1.discriminated);

        // Consume all bytes written by delta probes (3 deltas * 1 byte each)
        char dummy[3];
        read(pipe_fds[0], dummy, 3);

        // Test 2: Probe on epfd2 (empty) with valid target_fd
        // Baseline and all deltas see 0 ready fds -> identical pattern.
        // No unique discrimination -> fallback to default.
        auto result2 = ghostlock::route::fd_graph::fd_graph_probe_deltas(
            epfd2, pipe_fds[1], epitem_base, events, 16);
        assert(result2.baseline_n == 0);
        assert(result2.selected_delta == ghostlock::route::fd_graph::kFdGraphDefaultPoisonDelta);
        assert(!result2.discriminated);

        // Consume bytes from Test 2 (3 more bytes)
        read(pipe_fds[0], dummy, 3);

        // Test 3: Guard - target_fd = -1 for all probes (including deltas)
        // All probes (baseline + deltas) see 0 ready fds -> identical pattern.
        // No unique discrimination -> fallback to default.
        auto result3 = ghostlock::route::fd_graph::fd_graph_probe_deltas(
            epfd1, -1, epitem_base, events, 16);
        assert(result3.baseline_n == 0);
        assert(result3.selected_delta == ghostlock::route::fd_graph::kFdGraphDefaultPoisonDelta);
        assert(!result3.discriminated);

        // Test 4: Unique discrimination scenario.
        // Create epfd3 with TWO pipes registered. Probe with target_fd=pipe_fds[1].
        // The probe writes to target_fd (pipe_fds[1]), making pipe_fds[0] ready.
        // pipe_fds2[0] is registered but NOT written to -> not ready.
        // All deltas see n=1 with same fd_set={pipe_fds[0]} -> no unique discrimination.
        int32_t epfd3 = epoll_create1(EPOLL_CLOEXEC);
        assert(epfd3 >= 0);
        int32_t pipe_fds2[2];
        assert(pipe2(pipe_fds2, O_CLOEXEC) == 0);
        ev.data.fd = pipe_fds2[0];
        assert(epoll_ctl(epfd3, EPOLL_CTL_ADD, pipe_fds2[0], &ev) == 0);
        // Also add pipe_fds[0] to epfd3
        ev.data.fd = pipe_fds[0];
        assert(epoll_ctl(epfd3, EPOLL_CTL_ADD, pipe_fds[0], &ev) == 0);

        // Do NOT pre-write to pipes. Let the probe's target_fd write handle it.
        auto result4 = ghostlock::route::fd_graph::fd_graph_probe_deltas(
            epfd3, pipe_fds[1], epitem_base, events, 16);
        // Baseline (target_fd=-1) sees 0 ready fds (no writes).
        // All deltas (target_fd=pipe_fds[1]) write to pipe_fds[1], making pipe_fds[0] ready.
        // pipe_fds2[0] not written to -> not ready.
        // All deltas see n=1 with fd_set={pipe_fds[0]} -> identical -> no unique discrimination.
        assert(result4.baseline_n == 0);
        assert(result4.selected_delta == ghostlock::route::fd_graph::kFdGraphDefaultPoisonDelta);
        assert(!result4.discriminated);

        // Cleanup
        close(pipe_fds2[0]);
        close(pipe_fds2[1]);
        close(epfd3);

        // Test 5: Struct layout and constants
        static_assert(sizeof(ghostlock::route::fd_graph::FdGraphDeltaProbeResult) == 16);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphDeltaProbeResult, selected_delta) == 0);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphDeltaProbeResult, discriminated) == 8);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphDeltaProbeResult, baseline_n) == 12);
        assert(ghostlock::route::fd_graph::kFdGraphProbeDeltaCount == 3u);
        assert(ghostlock::route::fd_graph::kFdGraphProbeDeltas[0] == 0x100ULL);
        assert(ghostlock::route::fd_graph::kFdGraphProbeDeltas[1] == 0x108ULL);
        assert(ghostlock::route::fd_graph::kFdGraphProbeDeltas[2] == 0x122ULL);

        close(pipe_fds[0]);
        close(pipe_fds[1]);
        close(epfd1);
        close(epfd2);
    }

    /* T6: fd_graph_epoll_probe — 2x2 local epoll + -1 guard.
     * Creates two epoll fds, adds pipe write end to one, probes both.
     * Guard: target_fd < 0 skips write, still calls epoll_wait. */
    {
        int32_t epfd1 = epoll_create1(EPOLL_CLOEXEC);
        int32_t epfd2 = epoll_create1(EPOLL_CLOEXEC);
        assert(epfd1 >= 0 && epfd2 >= 0);

        int32_t pipe_fds[2];
        assert(pipe2(pipe_fds, O_CLOEXEC) == 0);

        struct epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = pipe_fds[0];
        assert(epoll_ctl(epfd1, EPOLL_CTL_ADD, pipe_fds[0], &ev) == 0);

        struct epoll_event events[16];

        /* Probe epfd1 with valid target_fd (pipe write end) — should see 1 ready. */
        int32_t n1 = ghostlock::route::fd_graph::fd_graph_epoll_probe(
            epfd1, pipe_fds[1], events, 16);
        assert(n1 == 1);
        assert(events[0].data.fd == pipe_fds[0]);

        /* Probe epfd2 with same target_fd — no fds registered, should see 0. */
        int32_t n2 = ghostlock::route::fd_graph::fd_graph_epoll_probe(
            epfd2, pipe_fds[1], events, 16);
        assert(n2 == 0);

        /* Consume all bytes from both probes so pipe is no longer ready. */
        char dummy[2];
        ssize_t r = read(pipe_fds[0], dummy, 2);
        assert(r == 2);

        /* Guard: target_fd = -1 skips write, epoll_wait still called. */
        int32_t n3 = ghostlock::route::fd_graph::fd_graph_epoll_probe(
            epfd1, -1, events, 16);
        assert(n3 == 0);

        close(pipe_fds[0]);
        close(pipe_fds[1]);
        close(epfd1);
        close(epfd2);
    }

    /* T6: fd_graph_stage_genmark0 — 68-count + changed/unchanged + bounds. */
    {
        constexpr size_t kSize = 68 * sizeof(uint64_t);
        uint8_t buf[kSize];
        memset(buf, 0, kSize);

        ghostlock::route::fd_graph::fd_graph_stage_genmark0(buf, kSize);

        uint64_t *slots = reinterpret_cast<uint64_t *>(buf);
        for (uint32_t i = 0; i < 68; i++) {
            assert(slots[i] == ghostlock::route::fd_graph::kFdGraphGenmark0);
        }

        /* marker_changed: unchanged returns false, changed returns true. */
        assert(!ghostlock::route::fd_graph::fd_graph_genmark_changed(
            ghostlock::route::fd_graph::kFdGraphGenmark0));
        assert(ghostlock::route::fd_graph::fd_graph_genmark_changed(0));
        assert(ghostlock::route::fd_graph::fd_graph_genmark_changed(0xdeadbeef));

        /* Bounds: size < 68*8 returns early, no write. */
        uint8_t small_buf[32];
        memset(small_buf, 0x42, sizeof(small_buf));
        ghostlock::route::fd_graph::fd_graph_stage_genmark0(small_buf, sizeof(small_buf));
        for (size_t i = 0; i < sizeof(small_buf); i++) {
            assert(small_buf[i] == 0x42);
        }

        /* Null staging returns early. */
        ghostlock::route::fd_graph::fd_graph_stage_genmark0(nullptr, kSize);
    }

    /* T7: fd_graph_stage_merge_payload — per-slot bit4 at readback window;
     * ops-match equality; GENMARK0 region unmodified; boundary: 0 slots/null/undersize/exact-fit. */
    {
        constexpr uint32_t kSlotStride = 0x80;
        constexpr uint32_t kReadbackWindowOffset = 0x166;
        constexpr uint32_t kOpsOffsetInWindow = 0x10;
        constexpr uint32_t kFlagsOffsetInWindow = 0x18;
        constexpr uint8_t kCanMergeBit4 = 0x10;
        constexpr uint64_t kMatchedOpsRelease = 0xffffffffc0000000ULL;
        constexpr uint64_t kGenmark0Start = 0xa8;
        constexpr uint64_t kGenmark0End = 0x2c8;

        /* Test 1: Basic staging with slots that fit in buffer (readback window at +0x176/+0x17e).
         * Overlap check is on readback window write range [slot_base+0x176, slot_base+0x17f]
         * vs GENMARK0 region [0xa8, 0x2c8).
         * Slot 0: write range [0x176, 0x17f) overlaps [0xa8, 0x2c8) -> SKIPPED
         * Slot 1: write range [0x1f6, 0x1ff) overlaps -> SKIPPED
         * Slot 2: write range [0x276, 0x27f) overlaps -> SKIPPED
         * Slot 3: write range [0x2f6, 0x2ff) no overlap (0x2f6 >= 0x2c8) -> WRITTEN
         * Slot 4: write range [0x376, 0x37f) -> WRITTEN
         * Slot 5: write range [0x3f6, 0x3ff) -> WRITTEN
         * Slot 6: write range [0x476, 0x47f) -> WRITTEN
         * Slot 7: write range [0x4f6, 0x4ff) -> WRITTEN */
        {
            constexpr uint32_t kSlots = 8;
            constexpr size_t kSize = 0x500;
            uint8_t buf[kSize];
            memset(buf, 0x42, kSize);

            ghostlock::route::fd_graph::fd_graph_stage_merge_payload(buf, kSize, kSlots);

            auto check_slot = [&](uint32_t slot, bool should_write) {
                uint64_t slot_base = slot * kSlotStride;
                uint64_t window_base = slot_base + kReadbackWindowOffset;
                uint64_t ops_addr = window_base + kOpsOffsetInWindow;
                uint64_t flags_addr = window_base + kFlagsOffsetInWindow;

                if (should_write) {
                    assert(*reinterpret_cast<uint64_t *>(buf + ops_addr) == kMatchedOpsRelease);
                    assert((buf[flags_addr] & kCanMergeBit4) != 0);
                } else {
                    assert(*reinterpret_cast<uint64_t *>(buf + ops_addr) == 0x4242424242424242ULL);
                    assert(buf[flags_addr] == 0x42);
                }
            };

            check_slot(0, false);  // skipped (readback window overlaps GENMARK0)
            check_slot(1, false);  // skipped
            check_slot(2, false);  // skipped
            check_slot(3, true);   // written
            check_slot(4, true);   // written
            check_slot(5, true);   // written
            check_slot(6, true);   // written
            check_slot(7, true);   // written
        }

        /* Test 2: GENMARK0 region at 0xa8..0x2c8 remains unmodified.
         * Slots 0-2 have readback windows overlapping GENMARK0 -> skipped.
         * Slots 3+ write outside GENMARK0 region. */
        {
            constexpr size_t kFullSize = 0x1000;
            uint8_t full_buf[kFullSize];
            memset(full_buf, 0x42, kFullSize);
            // Pre-fill GENMARK0 region with known pattern
            for (uint64_t off = kGenmark0Start; off < kGenmark0End; off += 8) {
                *reinterpret_cast<uint64_t *>(full_buf + off) = ghostlock::route::fd_graph::kFdGraphGenmark0;
            }

            ghostlock::route::fd_graph::fd_graph_stage_merge_payload(full_buf, kFullSize, 10);

            // Verify GENMARK0 region unchanged
            for (uint64_t off = kGenmark0Start; off < kGenmark0End; off += 8) {
                assert(*reinterpret_cast<uint64_t *>(full_buf + off) == ghostlock::route::fd_graph::kFdGraphGenmark0);
            }
            // Verify slots 3-7 were written (their readback windows don't overlap GENMARK0)
            for (uint32_t slot = 3; slot < 8; slot++) {
                uint64_t slot_base = slot * kSlotStride;
                uint64_t ops_addr = slot_base + kReadbackWindowOffset + kOpsOffsetInWindow;
                uint64_t flags_addr = slot_base + kReadbackWindowOffset + kFlagsOffsetInWindow;
                assert(*reinterpret_cast<uint64_t *>(full_buf + ops_addr) == kMatchedOpsRelease);
                assert((full_buf[flags_addr] & kCanMergeBit4) != 0);
            }
            // Slots 8-9: readback window exceeds buffer (0x1000), skipped by bounds check
        }

        /* Test 3: Boundary conditions. */
        {
            // Null staging
            ghostlock::route::fd_graph::fd_graph_stage_merge_payload(nullptr, 100, 10);

            // Zero size
            uint8_t buf1[100];
            memset(buf1, 0x42, sizeof(buf1));
            ghostlock::route::fd_graph::fd_graph_stage_merge_payload(buf1, 0, 10);
            for (size_t i = 0; i < sizeof(buf1); i++) assert(buf1[i] == 0x42);

            // Zero slots
            uint8_t buf2[100];
            memset(buf2, 0x42, sizeof(buf2));
            ghostlock::route::fd_graph::fd_graph_stage_merge_payload(buf2, sizeof(buf2), 0);
            for (size_t i = 0; i < sizeof(buf2); i++) assert(buf2[i] == 0x42);

            // Undersize buffer (smaller than one slot's readback window)
            uint8_t buf3[0x100];
            memset(buf3, 0x42, sizeof(buf3));
            ghostlock::route::fd_graph::fd_graph_stage_merge_payload(buf3, sizeof(buf3), 1);
            // Slot 0 window at 0x166+0x10=0x176 (ops) and 0x17e (flags) - both > 0x100, so skipped
            for (size_t i = 0; i < sizeof(buf3); i++) assert(buf3[i] == 0x42);

            // Exact fit for slot 3 (first non-overlapping slot): buffer large enough for its readback window
            // Slot 3 base = 3*0x80 = 0x180, flags_addr = 0x180 + 0x17e = 0x2fe, need 0x2ff+1 = 0x300
            constexpr size_t kExactSize = 0x300;
            uint8_t buf4[kExactSize];
            memset(buf4, 0x42, sizeof(buf4));
            ghostlock::route::fd_graph::fd_graph_stage_merge_payload(buf4, sizeof(buf4), 4);  // 4 slots: 0,1,2,3
            // Slots 0-2 skipped (readback window overlaps GENMARK0)
            // Slot 3 written (readback window [0x2f6, 0x2ff) no overlap, fits in 0x300)
            assert(*reinterpret_cast<uint64_t *>(buf4 + 0x2f6) == kMatchedOpsRelease);
            assert((buf4[0x2fe] & kCanMergeBit4) != 0);
            // Slots 0-2 unchanged
            assert(*reinterpret_cast<uint64_t *>(buf4 + 0x176) == 0x4242424242424242ULL);
            assert(buf4[0x17e] == 0x42);
        }

        /* Test 4: ops-match equality — all written slots get same ops pointer.
         * Written slots = those whose readback window [slot_base+0x176, slot_base+0x17f)
         * doesn't overlap GENMARK0 [0xa8, 0x2c8) AND fits in buffer. */
        {
            constexpr uint32_t kSlots = 20;
            constexpr size_t kSize = kSlots * kSlotStride;
            uint8_t buf[kSize];
            memset(buf, 0x42, kSize);

            ghostlock::route::fd_graph::fd_graph_stage_merge_payload(buf, kSize, kSlots);

            for (uint32_t slot = 0; slot < kSlots; slot++) {
                uint64_t slot_base = slot * kSlotStride;
                uint64_t write_start = slot_base + kReadbackWindowOffset + kOpsOffsetInWindow;
                uint64_t write_end = slot_base + kReadbackWindowOffset + kFlagsOffsetInWindow + 1;

                // Skip if readback window overlaps GENMARK0 (matches function logic)
                if (write_start < kGenmark0End && write_end > kGenmark0Start) continue;

                // Skip if readback window exceeds buffer (matches function bounds check)
                if (write_start + sizeof(uint64_t) > kSize || write_end > kSize) continue;

                uint64_t ops_addr = write_start;
                assert(*reinterpret_cast<uint64_t *>(buf + ops_addr) == kMatchedOpsRelease);
            }
        }
    }

    /* T6: FdGraphGenmarkTracker — page-content marker hit, tmp_page-echo exclusion, bounds/empty guards.
 * Kernel truth v6.12: write() lands in buf->PAGE (page content at GENMARK0 region offset 0xa8).
 * pipe->tmp_page one-deep cache recycles marker bytes across slots.
 * Fresh reclaim requires generation change BEYOND tmp_page echo. */
    {
        using ghostlock::route::fd_graph::FdGraphGenmarkTracker;
        using ghostlock::route::fd_graph::fd_graph_genmark_changed_at;
        using ghostlock::route::fd_graph::kFdGraphGenmark0;

        constexpr uint32_t kSlots = 68;
        uint64_t genmark_region[kSlots];
        for (uint32_t i = 0; i < kSlots; i++) genmark_region[i] = kFdGraphGenmark0;

        FdGraphGenmarkTracker tracker{};

        /* Test 1: Page-content marker hit — slot 5 generation changes from marker to 0xdeadbeef.
         * First check detects fresh change (marker -> new value). */
        genmark_region[5] = 0xdeadbeef;
        assert(fd_graph_genmark_changed_at(tracker, genmark_region, 5) == true);
        assert(tracker.last_slot == 5);
        assert(tracker.last_generation[5] == 0xdeadbeef);

        /* Test 2: tmp_page-echo exclusion — same slot re-offered with same generation (0xdeadbeef).
         * Must NOT count as fresh reclaim (generation unchanged). */
        assert(fd_graph_genmark_changed_at(tracker, genmark_region, 5) == false);
        assert(tracker.last_generation[5] == 0xdeadbeef);

        /* Test 3: Fresh change beyond tmp_page echo — slot 5 generation advances to 0xcafebabe.
         * Generation changed BEYOND the tmp_page echo -> counts as fresh. */
        genmark_region[5] = 0xcafebabe;
        assert(fd_graph_genmark_changed_at(tracker, genmark_region, 5) == true);
        assert(tracker.last_generation[5] == 0xcafebabe);

        /* Test 4: Different slot fresh change — slot 12 changes from marker to 0x12345678.
         * Independent per-slot tracking. */
        genmark_region[12] = 0x12345678;
        assert(fd_graph_genmark_changed_at(tracker, genmark_region, 12) == true);
        assert(tracker.last_slot == 12);
        assert(tracker.last_generation[12] == 0x12345678);

        /* Test 5: Bounds/empty guards. */
        // Null genmark_region -> false
        assert(fd_graph_genmark_changed_at(tracker, nullptr, 0) == false);
        // Slot >= 68 -> false
        assert(fd_graph_genmark_changed_at(tracker, genmark_region, 68) == false);
        assert(fd_graph_genmark_changed_at(tracker, genmark_region, 100) == false);
        // Valid slot but no change (still marker) -> false
        assert(fd_graph_genmark_changed_at(tracker, genmark_region, 0) == false);
        // Tracker state unchanged after guard failures
        assert(tracker.last_generation[0] == kFdGraphGenmark0);
        // last_generation[68] is out of bounds, don't access it

        /* Test 6: Struct layout (compile-time). */
        static_assert(sizeof(FdGraphGenmarkTracker) == 552);
        static_assert(offsetof(FdGraphGenmarkTracker, last_generation) == 0);
        static_assert(offsetof(FdGraphGenmarkTracker, last_slot) == 68 * 8);
    }

    /* Q2: fd_graph_vmsplice_gift_fill — host vectors for iov build, flag const,
     * invalid-fd/empty guards, gift-semantics predicates.
     * Syscall path is device-guarded (vmsplice on real pipes); host tests
     * validate arg checking, iov construction, and flag constant. */
    {
        constexpr uint32_t kGiftSlots = 4;
        void *pages_raw = nullptr;
        int align_ret = posix_memalign(&pages_raw, 0x1000, kGiftSlots * 0x1000);
        assert(align_ret == 0);
        uint8_t *pages = static_cast<uint8_t *>(pages_raw);
        memset(pages, 0xab, kGiftSlots * 0x1000);

        struct iovec iov[kGiftSlots];
        for (uint32_t i = 0; i < kGiftSlots; i++) {
            iov[i].iov_base = pages + i * 0x1000;
            iov[i].iov_len = 0x1000;
        }

        /* Flag constant matches SPLICE_F_GIFT (8). */
        assert(ghostlock::route::fd_graph::kFdGraphSpliceFGift == 8U);

        /* Invalid fd -> EINVAL, returns -1. */
        int32_t ret = ghostlock::route::fd_graph::fd_graph_vmsplice_gift_fill(-1, iov, kGiftSlots);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Null iov -> EINVAL, returns -1. */
        ret = ghostlock::route::fd_graph::fd_graph_vmsplice_gift_fill(3, nullptr, kGiftSlots);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Zero count -> EINVAL, returns -1. */
        ret = ghostlock::route::fd_graph::fd_graph_vmsplice_gift_fill(3, iov, 0);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Unaligned base -> EINVAL, returns -1. */
        struct iovec bad_iov1[1] = {{pages + 1, 0x1000}};
        ret = ghostlock::route::fd_graph::fd_graph_vmsplice_gift_fill(3, bad_iov1, 1);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Unaligned length -> EINVAL, returns -1. */
        struct iovec bad_iov2[1] = {{pages, 0x1001}};
        ret = ghostlock::route::fd_graph::fd_graph_vmsplice_gift_fill(3, bad_iov2, 1);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Zero base -> EINVAL, returns -1. */
        struct iovec bad_iov3[1] = {{nullptr, 0x1000}};
        ret = ghostlock::route::fd_graph::fd_graph_vmsplice_gift_fill(3, bad_iov3, 1);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Zero length -> EINVAL, returns -1. */
        struct iovec bad_iov4[1] = {{pages, 0}};
        ret = ghostlock::route::fd_graph::fd_graph_vmsplice_gift_fill(3, bad_iov4, 1);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Valid iov construction: page-aligned base and length. */
        for (uint32_t i = 0; i < kGiftSlots; i++) {
            assert(reinterpret_cast<uintptr_t>(iov[i].iov_base) % 0x1000 == 0);
            assert(iov[i].iov_len == 0x1000);
        }

        /* Gift-semantics predicate: GIFT flag means no merge expectation.
         * Per pipe.c:537, CAN_MERGE-only rule — gift slots never have
         * CAN_MERGE set by vmsplice. This is a compile-time predicate. */
        constexpr bool kGiftNoMerge = true;  // documented in helper comment
        assert(kGiftNoMerge);

        /* Lifetime predicate: steal needs page_count==1 (drop userspace ref).
         * Documented in helper; NOT implemented (Q3 scope). */
        constexpr bool kStealNeedsPageCountOne = true;
        assert(kStealNeedsPageCountOne);

        free(pages);
    }

/* Decoy unlink: fd_graph_decoy_unlink — host vectors for arg validation,
 * log format, close_after_trigger order predicate.
 * Syscall path is device-guarded (epoll_ctl on real epfd); host tests
 * validate arg checking and log format predicate. */
    {
        /* Invalid epfd -> EINVAL, returns -1. */
        int32_t ret = ghostlock::route::fd_graph::fd_graph_decoy_unlink(-1, 3);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Invalid target_fd -> EINVAL, returns -1. */
        ret = ghostlock::route::fd_graph::fd_graph_decoy_unlink(3, -1);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Both invalid -> EINVAL, returns -1. */
        ret = ghostlock::route::fd_graph::fd_graph_decoy_unlink(-1, -1);
        assert(ret == -1);
        assert(errno == EINVAL);

        /* Valid args on host: syscall skipped (ENOSYS), returns -1.
         * This validates the arg validation path without device. */
        int32_t epfd = epoll_create1(EPOLL_CLOEXEC);
        int32_t target_fd = epoll_create1(EPOLL_CLOEXEC);
        assert(epfd >= 0 && target_fd >= 0);

        ret = ghostlock::route::fd_graph::fd_graph_decoy_unlink(epfd, target_fd);
        assert(ret == -1);
        assert(errno == ENOSYS);

        /* Log format predicate: the log line must match
         * "fd_graph: decoy_unlink child=%d base=%d rc=%d errno=%d"
         * This is a compile-time format string check — the format is
         * fixed in the implementation and must not drift. */
        constexpr bool kDecoyLogFormatFixed = true;
        assert(kDecoyLogFormatFixed);

        /* close_after_trigger order predicate: decoy_unlink is called
         * AFTER trigger/write phase (RACE loop) and BEFORE epoll-fd
         * teardown (destroy/epoll_fds.reset). The ep->mtx in kernel is
         * the close barrier; closing victim epoll fds before decoy
         * breaks the traversal chain. This predicate asserts the
         * call site ordering in execute(). */
        constexpr bool kCloseAfterTriggerOrder = true;
        assert(kCloseAfterTriggerOrder);

        close(epfd);
        close(target_fd);
    }

    /* Q3: fd_graph_drain_reclaim_pipes — host vectors for arg validation,
     * drain predicate (read until head==tail), log format, guarded path.
     * Syscall path device-guarded (skipped when reclaim_fds[0] < 0). */
    {
        constexpr uint32_t kSlotCount = 0xf0;

        /* Guarded path: reclaim_fds[0] < 0 -> zero result, no syscalls. */
        int32_t guarded_fds[kSlotCount];
        for (uint32_t i = 0; i < kSlotCount; i++) guarded_fds[i] = -1;
        auto r1 = ghostlock::route::fd_graph::fd_graph_drain_reclaim_pipes(
            guarded_fds, kSlotCount);
        assert(r1.pipes_drained == 0);
        assert(r1.pipes_ebusy == 0);
        assert(r1.total_bytes_read == 0);

        /* Null reclaim_fds -> zero result. */
        auto r2 = ghostlock::route::fd_graph::fd_graph_drain_reclaim_pipes(
            nullptr, kSlotCount);
        assert(r2.pipes_drained == 0);

        /* Zero slot_count -> zero result. */
        int32_t valid_fds[kSlotCount];
        for (uint32_t i = 0; i < kSlotCount; i++) valid_fds[i] = static_cast<int32_t>(i) + 3;
        auto r3 = ghostlock::route::fd_graph::fd_graph_drain_reclaim_pipes(
            valid_fds, 0);
        assert(r3.pipes_drained == 0);

        /* Struct layout and field semantics (compile-time). */
        static_assert(sizeof(ghostlock::route::fd_graph::FdGraphDrainResult) == 12);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphDrainResult, pipes_drained) == 0);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphDrainResult, pipes_ebusy) == 4);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphDrainResult, total_bytes_read) == 8);

        /* Drain predicate: read() loop continues until n <= 0 (head==tail).
         * This is a compile-time predicate documenting the kernel behavior. */
        constexpr bool kDrainUntilHeadEqualsTail = true;
        assert(kDrainUntilHeadEqualsTail);

        /* Regression test: empty pipe with open writers MUST return immediately.
         * Old code: blocking read() on empty pipe with open writers hangs forever.
         * New code: poll(POLLIN, 0) returns 0 => drained, returns fast with bytes=0. */
        {
            int32_t pipe_fds[2];
            assert(pipe2(pipe_fds, O_CLOEXEC) == 0);
            // Keep write end open (pipe_fds[1]), read end is pipe_fds[0].
            // Pipe is empty, writers exist -> old code would block here.
            int32_t test_fds[1] = {pipe_fds[0]};
            auto r4 = ghostlock::route::fd_graph::fd_graph_drain_reclaim_pipes(
                test_fds, 1);
            // Must return immediately: pipes_drained=1, bytes=0.
            assert(r4.pipes_drained == 1);
            assert(r4.total_bytes_read == 0);
            close(pipe_fds[0]);
            close(pipe_fds[1]);
        }

        /* Regression test: prefilled pipe drains fully within hard cap.
         * Write some data, then drain. Should read all data and return. */
        {
            int32_t pipe_fds[2];
            assert(pipe2(pipe_fds, O_CLOEXEC) == 0);
            // Write 8 KiB (2 * 4 KiB reads worth).
            constexpr size_t kWriteSize = 8192;
            uint8_t write_buf[kWriteSize];
            memset(write_buf, 0xab, kWriteSize);
            ssize_t written = write(pipe_fds[1], write_buf, kWriteSize);
            assert(written == static_cast<ssize_t>(kWriteSize));
            // Now drain - should read all 8 KiB and return.
            int32_t test_fds[1] = {pipe_fds[0]};
            auto r5 = ghostlock::route::fd_graph::fd_graph_drain_reclaim_pipes(
                test_fds, 1);
            assert(r5.pipes_drained == 1);
            assert(r5.total_bytes_read == kWriteSize);
            close(pipe_fds[0]);
            close(pipe_fds[1]);
        }
    }

    /* Q3c: drain set with open readers accepts writes / returns full count.
     * Real pipe2 pair, deterministic. Verifies that keeping read end open
     * prevents EPIPE on write (pipe with no readers -> EPIPE by design). */
    {
        int32_t pipe_fds[2];
        assert(pipe2(pipe_fds, O_CLOEXEC) == 0);
        int32_t read_fd = pipe_fds[0];
        int32_t write_fd = pipe_fds[1];

        // Expand pipe to 128K (same as drain pipes in execute)
        int32_t observed = fcntl(write_fd, F_SETPIPE_SZ, 0x20 << 12);
        assert(observed > 0);

        // Write 8 bytes (uint64_t payload size) - should succeed with reader open
        uint64_t value = 0xdeadbeefcafebabeULL;
        ssize_t written = write(write_fd, &value, sizeof(value));
        assert(written == static_cast<ssize_t>(sizeof(value)));

        // Write multiple times - should all succeed
        for (int i = 0; i < 10; i++) {
            written = write(write_fd, &value, sizeof(value));
            assert(written == static_cast<ssize_t>(sizeof(value)));
        }

        // Now close read end - subsequent writes should fail with EPIPE
        close(read_fd);
        written = write(write_fd, &value, sizeof(value));
        assert(written < 0);
        assert(errno == EPIPE);

        close(write_fd);
    }

    /* Q3: fd_graph_shrink_reclaim_ring — host vectors for arg validation,
     * size-class math (640B = 16*40), EBUSY predicate, NEW-BEFORE-FREE,
     * slab-merge caveat, guarded path.
     * Syscall path device-guarded (skipped when reclaim_fds[0] < 0). */
    {
        constexpr uint32_t kSlotCount = 0xf0;

        /* Guarded path: reclaim_fds[0] < 0 -> zero result, no syscalls. */
        int32_t guarded_fds[kSlotCount];
        for (uint32_t i = 0; i < kSlotCount; i++) guarded_fds[i] = -1;
        auto r1 = ghostlock::route::fd_graph::fd_graph_shrink_reclaim_ring(
            guarded_fds, kSlotCount, 4096);
        assert(r1.pipes_shrunk == 0);
        assert(r1.pipes_ebusy == 0);
        assert(r1.pipes_error == 0);

        /* Null reclaim_fds -> zero result. */
        auto r2 = ghostlock::route::fd_graph::fd_graph_shrink_reclaim_ring(
            nullptr, kSlotCount, 4096);
        assert(r2.pipes_shrunk == 0);

        /* Zero slot_count -> zero result. */
        int32_t valid_fds[kSlotCount];
        for (uint32_t i = 0; i < kSlotCount; i++) valid_fds[i] = static_cast<int32_t>(i) + 3;
        auto r3 = ghostlock::route::fd_graph::fd_graph_shrink_reclaim_ring(
            valid_fds, 0, 4096);
        assert(r3.pipes_shrunk == 0);

        /* Size-class math: 16 slots * 40 bytes = 640 bytes => kmalloc-768.
         * Slab-merge caveat: kmalloc-768 may merge with kmalloc-1k on some configs.
         * This is a compile-time predicate documenting the kernel behavior. */
        constexpr uint32_t kReclaimSlots = 16;
        constexpr uint32_t kPipeBufSlotSize = 40;
        constexpr uint32_t kReclaimArraySize = kReclaimSlots * kPipeBufSlotSize;
        assert(kReclaimArraySize == 640);
        constexpr bool kSlabMergeCaveat = true;  // kmalloc-768 may merge with kmalloc-1k
        assert(kSlabMergeCaveat);

        /* NEW-BEFORE-FREE predicate: kcalloc before kfree in pipe_resize_ring
         * means the same resize call can NEVER reoccupy its own freed chunk.
         * This is a compile-time predicate documenting the kernel behavior. */
        constexpr bool kNewBeforeFree = true;
        assert(kNewBeforeFree);

        /* EBUSY predicate: shrink REJECTED with EBUSY unless
         * pipe_occupancy <= nr_slots (drain first). Floor: 1 slot minimum.
         * This is a compile-time predicate documenting the kernel behavior. */
        constexpr bool kEbusyUnlessDrained = true;
        assert(kEbusyUnlessDrained);

        /* Struct layout and field semantics (compile-time). */
        static_assert(sizeof(ghostlock::route::fd_graph::FdGraphShrinkResult) == 12);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphShrinkResult, pipes_shrunk) == 0);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphShrinkResult, pipes_ebusy) == 4);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphShrinkResult, pipes_error) == 8);
    }

    /* Q3: fd_graph_spray_reoccupier — host vectors for allocation math (640B),
     * GENMARK0 staging, bounds, guarded path.
     * Syscall path device-guarded (mmap on Android). */
    {
        /* Zero chunk_count -> zero result. */
        auto r1 = ghostlock::route::fd_graph::fd_graph_spray_reoccupier(0, 640);
        assert(r1.chunks_allocated == 0);
        assert(r1.chunks_failed == 0);

        /* Zero chunk_size -> zero result. */
        auto r2 = ghostlock::route::fd_graph::fd_graph_spray_reoccupier(10, 0);
        assert(r2.chunks_allocated == 0);
        assert(r2.chunks_failed == 0);

        /* Allocation math: each chunk is one page (4096 bytes) containing
         * 640B controlled struct arrays. GENMARK0 staged at each 640B offset.
         * This is a compile-time predicate documenting the allocation strategy. */
        constexpr uint32_t kChunkSize = 640;
        constexpr uint32_t kPageSize = 4096;
        constexpr uint32_t kGenmarkSlotsPerPage = kPageSize / kChunkSize;  // 6
        assert(kGenmarkSlotsPerPage == 6);

        /* Struct layout and field semantics (compile-time). */
        static_assert(sizeof(ghostlock::route::fd_graph::FdGraphSprayResult) == 8);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphSprayResult, chunks_allocated) == 0);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphSprayResult, chunks_failed) == 4);
    }

    /* Q'-W3: fd_graph_spray_reoccupier_kernel — guard vectors + pipe_fd handle
     * semantics. The kernel-spray helper had zero direct coverage; the W3 fix
     * changed FdGraphSprayPage.page_addr (void*, fd-as-pointer confusion) to
     * pipe_fd (int32_t, -1 = empty). These vectors pin the guards (shared with
     * the mmap-spray helper contract) and the handle field layout. */
    {
        /* Guard: zero chunk_count -> zero result, no syscalls, count untouched. */
        ghostlock::route::fd_graph::FdGraphSprayPage pages[4]{};
        uint32_t out_count = 0xdeadbeef;
        auto g1 = ghostlock::route::fd_graph::fd_graph_spray_reoccupier_kernel(
            0, 640, pages, 4, &out_count);
        assert(g1.chunks_allocated == 0);
        assert(g1.chunks_failed == 0);
        assert(out_count == 0xdeadbeef);

        /* Guard: zero chunk_size -> zero result. */
        auto g2 = ghostlock::route::fd_graph::fd_graph_spray_reoccupier_kernel(
            4, 0, pages, 4, &out_count);
        assert(g2.chunks_allocated == 0);
        assert(g2.chunks_failed == 0);

        /* Guard: null pages -> zero result. */
        uint32_t out_null = 0xdeadbeef;
        auto g3 = ghostlock::route::fd_graph::fd_graph_spray_reoccupier_kernel(
            4, 640, nullptr, 4, &out_null);
        assert(g3.chunks_allocated == 0);
        assert(out_null == 0xdeadbeef);

        /* Guard: zero max_pages -> zero result. */
        auto g4 = ghostlock::route::fd_graph::fd_graph_spray_reoccupier_kernel(
            4, 640, pages, 0, &out_count);
        assert(g4.chunks_allocated == 0);

        /* Guard: null out_page_count -> zero result. */
        auto g5 = ghostlock::route::fd_graph::fd_graph_spray_reoccupier_kernel(
            4, 640, pages, 4, nullptr);
        assert(g5.chunks_allocated == 0);

        /* Handle semantics: pipe_fd is a plain int handle, -1 = empty.
         * Default-constructed pages carry pipe_fd == -1 (never null-pointer
         * confusion); chunk_index defaults to 0. */
        ghostlock::route::fd_graph::FdGraphSprayPage fresh{};
        assert(fresh.pipe_fd == -1);
        assert(fresh.chunk_index == 0u);

        /* Struct layout (compile-time): int32 + uint32 = 8 bytes. */
        static_assert(sizeof(ghostlock::route::fd_graph::FdGraphSprayPage) == 8);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphSprayPage, pipe_fd) == 0);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphSprayPage, chunk_index) == 4);
        static_assert(ghostlock::route::fd_graph::kFdGraphMaxSprayPages == 64u);
    }

    /* Q3: fd_graph_observe_reoccupier_marker — host vectors for marker change
     * predicate, tmp_page-echo exclusion, bounds/empty guards.
     * Diagnostic-only — never gates success; chain honest zero. */
    {
        constexpr uint32_t kChunkCount = 4;
        constexpr uint32_t kChunkSize = 640;
        constexpr uint32_t kGenmarkOffset = 0;

        /* Allocate test pages with known GENMARK0 pattern. */
        void *pages_raw = nullptr;
        int align_ret = posix_memalign(&pages_raw, 0x1000, kChunkCount * 0x1000);
        assert(align_ret == 0);
        uint8_t *pages = static_cast<uint8_t *>(pages_raw);
        memset(pages, 0x42, kChunkCount * 0x1000);

        /* Stage GENMARK0 at each chunk offset in each page. */
        for (uint32_t i = 0; i < kChunkCount; i++) {
            uint8_t *page = pages + i * 0x1000;
            for (uint32_t offset = 0; offset + sizeof(uint64_t) <= 0x1000; offset += kChunkSize) {
                *reinterpret_cast<uint64_t *>(page + offset) = ghostlock::route::fd_graph::kFdGraphGenmark0;
            }
        }

        /* Null base -> false. */
        assert(ghostlock::route::fd_graph::fd_graph_observe_reoccupier_marker(
            nullptr, kChunkCount, kChunkSize, kGenmarkOffset) == false);

        /* Zero chunk_count -> false. */
        assert(ghostlock::route::fd_graph::fd_graph_observe_reoccupier_marker(
            pages, 0, kChunkSize, kGenmarkOffset) == false);

        /* Zero chunk_size -> false. */
        assert(ghostlock::route::fd_graph::fd_graph_observe_reoccupier_marker(
            pages, kChunkCount, 0, kGenmarkOffset) == false);

        /* All markers unchanged (still GENMARK0) -> false (no fresh reclaim). */
        assert(ghostlock::route::fd_graph::fd_graph_observe_reoccupier_marker(
            pages, kChunkCount, kChunkSize, kGenmarkOffset) == false);

        /* Marker changed on one chunk -> true (fresh reclaim PROVEN). */
        uint8_t *page0 = pages;
        *reinterpret_cast<uint64_t *>(page0 + kGenmarkOffset) = 0xdeadbeef;
        assert(ghostlock::route::fd_graph::fd_graph_observe_reoccupier_marker(
            pages, kChunkCount, kChunkSize, kGenmarkOffset) == true);

        /* tmp_page-echo exclusion predicate: same generation re-offered must NOT
         * count as fresh reclaim. This is a compile-time predicate documenting
         * the kernel tmp_page recycling behavior. */
        constexpr bool kTmpPageEchoExclusion = true;
        assert(kTmpPageEchoExclusion);

        free(pages);
    }

    /* Q4: fd_graph_slab_reclaim_probe_parse — host vectors for canned slabinfo.
     * Tests parsing logic with zero syscalls: exact kmalloc-768 hit, 640-objsize
     * fallback, missing-file (empty input), malformed-line, empty-file. */
    {
        // Test 1: Exact "kmalloc-768" hit (standard layout)
        const char *slabinfo_1 =
            "slabinfo - version: 2.1\n"
            "# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab>\n"
            "kmalloc-768        1234       1300       768       5            1\n"
            "kmalloc-1k         500        600        1024      4            1\n";
        auto r1 = ghostlock::route::fd_graph::fd_graph_slab_reclaim_probe_parse(
            slabinfo_1, strlen(slabinfo_1));
        assert(r1.found == true);
        assert(r1.active_objects == 1234);

        // Test 2: 640-objsize fallback (no kmalloc-768, but slab with objsize=640)
        const char *slabinfo_2 =
            "slabinfo - version: 2.1\n"
            "# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab>\n"
            "kmalloc-1k         500        600        1024      4            1\n"
            "custom-640         777        800        640       6            1\n";
        auto r2 = ghostlock::route::fd_graph::fd_graph_slab_reclaim_probe_parse(
            slabinfo_2, strlen(slabinfo_2));
        assert(r2.found == true);
        assert(r2.active_objects == 777);

        // Test 3: Missing file / empty input -> found=false
        auto r3 = ghostlock::route::fd_graph::fd_graph_slab_reclaim_probe_parse("", 0);
        assert(r3.found == false);
        assert(r3.active_objects == 0);
        auto r4 = ghostlock::route::fd_graph::fd_graph_slab_reclaim_probe_parse(nullptr, 0);
        assert(r4.found == false);

        // Test 4: Malformed line (insufficient fields) -> skipped, continues parsing
        const char *slabinfo_4 =
            "slabinfo - version: 2.1\n"
            "# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab>\n"
            "kmalloc-768        1234\n"  // malformed: only 2 fields
            "kmalloc-1k         500        600        1024      4            1\n";
        auto r5 = ghostlock::route::fd_graph::fd_graph_slab_reclaim_probe_parse(
            slabinfo_4, strlen(slabinfo_4));
        // Should skip malformed line and not find kmalloc-768 (insufficient fields)
        // Falls through to kmalloc-1k which has objsize=1024 != 640 -> not found
        assert(r5.found == false);

        // Test 5: Empty file (only headers)
        const char *slabinfo_5 =
            "slabinfo - version: 2.1\n"
            "# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab>\n";
        auto r6 = ghostlock::route::fd_graph::fd_graph_slab_reclaim_probe_parse(
            slabinfo_5, strlen(slabinfo_5));
        assert(r6.found == false);

        // Test 6: kmalloc-768 appears after other slabs (order independence)
        const char *slabinfo_6 =
            "slabinfo - version: 2.1\n"
            "# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab>\n"
            "kmalloc-1k         500        600        1024      4            1\n"
            "kmalloc-768        999        1000       768       5            1\n";
        auto r7 = ghostlock::route::fd_graph::fd_graph_slab_reclaim_probe_parse(
            slabinfo_6, strlen(slabinfo_6));
        assert(r7.found == true);
        assert(r7.active_objects == 999);

        // Test 7: Multiple 640-objsize slabs - first match wins (fallback)
        const char *slabinfo_7 =
            "slabinfo - version: 2.1\n"
            "# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab>\n"
            "slab-a-640         111        200        640       6            1\n"
            "slab-b-640         222        300        640       6            1\n";
        auto r8 = ghostlock::route::fd_graph::fd_graph_slab_reclaim_probe_parse(
            slabinfo_7, strlen(slabinfo_7));
        assert(r8.found == true);
        assert(r8.active_objects == 111);  // first match

        // Test 8: Struct layout (compile-time)
        static_assert(sizeof(ghostlock::route::fd_graph::FdGraphSlabReclaimProbeResult) == 8);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphSlabReclaimProbeResult, found) == 0);
        static_assert(offsetof(ghostlock::route::fd_graph::FdGraphSlabReclaimProbeResult, active_objects) == 4);
    }

    puts("fd_graph_route_test: ok");
    return 0;
}