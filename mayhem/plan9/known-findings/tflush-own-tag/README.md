# plan9: a Tflush naming its own tag deadlocks the connection (hang)

**Reproducer:** `repro` (9 bytes): `size=9 type=108 (Tflush) tag=1 oldtag=1`.
`fuzz_plan9-standalone repro` never returns. The same frame with `oldtag=2` returns at once.

**Cause:** `Handler::HandleFlush` (`src/linux/plan9/p9handler.cpp:1141`) searches the connection's
in-flight requests for `oldtag`. The Tflush itself is already tracked under its own tag, so when
`oldtag == tag` it finds itself. It marks itself cancelled, takes ownership, and then waits for
itself to complete before sending Rflush. That wait never ends.

**Impact:** any client of the 9P server (the guest-side file server that init runs) can hang its
connection with one 9-byte message. After that, `FileSystem::Pause()` (`p9fs.cpp:163`, called by
init's `StopPlan9Server`) blocks forever, so the server can no longer be stopped. The harness hangs
in the same place.

**Fix (one line):** in `HandleFlush`, skip the current request, or answer at once when
`oldTag` equals the Tflush's own tag, before searching `m_Requests->Requests`.
