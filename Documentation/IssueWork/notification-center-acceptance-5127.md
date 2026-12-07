# Notification Center acceptance: #49, #175 and #176

On 2026-12-07, three acceptance tests ran through Xcode's app test host against
the real macOS UserNotifications service on the Mac Studio. All three passed;
none skipped. NotificationManager and NotificationDigest source blobs match
the committed source used to build private 5127. This is OS integration evidence,
not an invocation of the installed application binary or a mock-delivery receipt.

- Critical-only filtering rejects a routine medium observation before OS submission.
- Pending digest replacement advances its count from one to three without moving
  its original ten-minute window deadline.
- The fixture expedites only its own OS request to avoid a ten-minute wait.
  Delivered replacement advances the same entry to five, with passive delivery,
  no sound and no foreground banner options. Removing that entry and refreshing
  again does not recreate it.
- A separately seeded protected entry updates from one to three occurrences under
  the same ID, with passive/no-sound refresh and no duplicate delivered entry.

Each fixture uses fresh IDs, labels its visible content synthetic/no threat,
and removes only those IDs. Tests do not request notification authorization,
change saved settings, perform protected filesystem operations, or create/delete
incident history. The in-memory manager threshold is restored after each test.
The durable-persistence boundary remains covered by the existing digest/queue
regressions; the OS fixture does not pretend its seed was a persisted incident.

CI or unavailable interactive authorization explicitly skips these tests; skipped
tests must not be claimed as OS acceptance. Existing authorization was available
for the recorded local run. Evidence and source-blob receipts remain in the
ignored `build/IssueValidation/notification-center-20261207/` directory.

The notification fixes are ready for release consideration with this evidence.
Close the corresponding runtime issues only when the release containing their
fixes ships. No main merge, appcast change or public release occurred here.
