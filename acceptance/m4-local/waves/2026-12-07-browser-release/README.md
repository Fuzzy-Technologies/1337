# Release-only Chromium verification for #715

Final author head `3a4a0b81e77d39bf57244c521eaef6a73fc5fc7c` and tree
`99108e706aef99564b822b133da48689e8b36d93`.

The named browser job admits a full-profile, ready pull request into `master`.
All nine previous job steps keep their exact definitions. After the three
existing browser test commands, the release job switches to a non-editable
wheel and verifies the owned journey serially. The JUnit gate requires all six
existing cases and rejects skipped, failed or errored rows.

| Check | Local result |
| --- | --- |
| [Browser and browser-journey units](develop-units.xml) | 121 passed in 0.99 seconds in a Python 3.13.5 environment without Playwright. |
| [Routing and release-receipt checks](workflow-routing.xml) | 19 passed in 0.81 seconds. The actual JUnit gate also accepted the original native receipt below. |
| [Explicit native suite without opt-in](default-no-browser.xml) | Six expected skips in 0.09 seconds. The ordinary `pytest` selection is `tests/unit`. |
| [Installed wheel and shared Chromium](shared-browser-install.json) | Executed the final setup step offline with original pinned files. The console entry point returned `1337 0.3.0`. Both lookup layouts resolved to the same executable inode. |
| [Earlier isolated installed-wheel journey](prior-installed-native-serial.xml) | Playwright 1.65.2 and Chromium 159.0.8154.6 in Debian 13 without a NIC. Six passed, zero skipped, in 96.249 seconds. The current wheel and native test source match those bytes. |

The pinned engine remains a release dependency. This work invokes no hosted
release or publication workflow.

## Local release-lane rehearsal

One native rehearsal ran on intermediate head `48a0071ff7615fe578eafee8b4dd74e994341ff8`
in a QEMU TCG Debian 13 guest. It confirmed the installed Chromium version and
shared cache path. The earlier rehearsal implementation changed how existing
tests obtained the environment and ran the new journey with two workers.

- [Owner lifecycle](rehearsal-browser-owner.xml) hit two startup readiness deadlines.
- [Offline DOM](rehearsal-browser-dom.xml) hit the closed synthetic page timeout.
- [Renderer](rehearsal-path-renderer-browser.xml) passed two genuine Chromium cases.
  The other two cases failed because the rehearsal harness unpacked the wheel
  without installing the `1337` console script.
- The VM reached its outer 360-second limit during the journey step. Pytest
  progress showed four passes and one failure before termination. The journey
  produced no complete JUnit or terminal marker in this rehearsal.

The final change restores all previous job commands and environment setup,
keeps their deadlines, and uses the serial schedule from the successful
original journey receipt for the added step. The final package setup and the
release predicate were verified locally. See [the source pins and counts](verification.json).

After the squash into `develop`, all 573 targeted tests passed again in 3.34 seconds without Playwright. The landed tree matches the independently calculated merge tree. [Squash and review receipt](landed.json) · [Post-squash JUnit](landed-unit.xml)
