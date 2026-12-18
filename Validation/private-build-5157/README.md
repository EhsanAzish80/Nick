# Nick 5.2.0 (5157) · Strict Mode login Keychain check

On 2026-12-18 the Mac Studio ran the private combined candidate at 5db984b89e327dab6095b01b9f7abcc3aa002afd. Its installer SHA-256 was `1a08df66ed55872065c253050f1310f78aebf8117c04cc490c446fe6e8139aa6`. This draft isolates the same source patch on #231. The installed result applies to the combined candidate.

**Pass.** Both extensions remained active with unchanged process IDs. An ad hoc helper copied an ordinary database successfully. A platform reader read the synthetic login database successfully. The same helper then tried to copy that database outside its Keychains directory. It returned EPERM (1), no destination appeared and one new protected denial matched both the helper PID and exact source on the same signal. Nick denied the source read. This does not establish delivery of AUTH_COPYFILE.

The earlier 5156 check used plain text that could not satisfy fallback content verification. The 5157 check used disposable SQLite data. The comparison cannot isolate the effect of the code change alone. No live secrets, settings changes or history cleanup were required. This single run does not measure default mode, all legitimate apps or general malware coverage.
