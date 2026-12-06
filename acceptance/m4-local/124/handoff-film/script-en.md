# Saved-form handoff

The **2:10** video sequences eight frames from a fresh local run. Four are Chromium captures of the actual HTML files, and four display command output. Section times are editorial reading and suggested narration times. The video has no audio track and includes selectable English and Russian subtitles.

## 00:00–00:15 · Three saved forms

A wheel was built from a clean revision and installed by its SHA-256. The version and the hashes of three saved inputs are on screen. These synthetic records describe one form. Every product command reads local files. A process filter denies creation of IPv4 and IPv6 network sockets.

[PNG](frames/01-inputs.png)

## 00:15–00:31 · Sender overview

The sender opens the actual HTML overview. Two inputs were assessed. The third has unknown session context and is counted separately. One form has a recognized hidden field. Another does not. The input with unknown context contributes no finding.

[PNG](frames/02-sender.png)

## 00:31–00:46 · Observation in the saved form

Findings shows one informational observation about the markup of the saved POST form. The saved bytes let the reviewer check for a field in the HTML. Server-side token validation remains unassessed.

[PNG](frames/03-finding.png)

## 00:46–01:01 · Follow the finding to its input

In Chromium, following Input 1 takes the reviewer to the original input row within the same report. The first input was assessed and flagged. The other two retain their own outcomes, including the unknown context.

[PNG](frames/04-input.png)

## 01:01–01:18 · Open the transferred workspace

The workspace is copied into a separate recipient directory. The original form JSON files and the sender's directory stay in place. Reopening verified one evidence record and restored the model revision. The displayed fields come from the command's JSON output.

[PNG](frames/05-copy.png)

## 01:18–01:35 · Recipient report

A new HTML report was exported from the received workspace and opened from disk. Its Findings section displays the same informational observation. The recipient reads the retained model and its results. The export explicitly records that scan completeness was not assessed.

[PNG](frames/06-report.png)

## 01:35–01:52 · Verify the report bytes

To check the handoff, compute SHA-256 over the sender's model HTML and the recipient's new file. Both file names are shown. Both hashes match each other and the digest returned by the exporter. Each report contains 37,697 bytes in this run.

[PNG](frames/07-digests.png)

## 01:52–02:10 · Reject a damaged copy

One byte was appended to the evidence blob in a separate copy of the received workspace. A second export returned an integrity failure. The exit code is four. The refused export created no file. The intact recipient report still has the same SHA-256.

[PNG](frames/08-refusal.png)
