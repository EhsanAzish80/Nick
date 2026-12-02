# Nick 5.1.7 build 5126 — Remote Login status correction

This maintenance build fixes the misleading Remote Login presentation reported in [issue #173](https://github.com/EhsanAzish80/Nick/issues/173).

- Unknown Remote Login results explain that Nick could not verify the setting.
- Home, Quick Check and system-audit issue counts include confirmed failures and warnings. An unverified setting stays visible in its own state.
- The settings summary shows which checks were verified. An unknown result cannot select the enabled-state description or a disable action.
- Confirmed enabled and disabled Remote Login results retain their correct wording and actions.

The maintainer confirmed the correction after installing private build 5126. All 1,241 local Xcode tests passed with zero failures or skips. The public installer is the exact signed, notarized package tested privately.

On Macs where macOS restricts the settings query, Remote Login can still show Unknown with an unverified explanation. The actual switch is in System Settings → General → Sharing.

Build 5126 includes the [previous 5.1.7 fixes](https://github.com/EhsanAzish80/Nick/releases/tag/v5.1.7). Historical intermittent UI stalls, kernel terminations and full Backblaze/Time Machine workload confirmation remain separate investigations.
