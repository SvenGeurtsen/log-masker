# Measurements

**Read this first.** All documents are synthetic. The numbers are no prediction for real customer logs. A document holds several similar lines, so the 95% intervals, in brackets, were made by drawing whole documents or whole sources again.

Terms used below:

- **Hidden:** every character of the value was replaced.
- **Remainder:** something sensitive stayed readable in the log.
- **Silent:** a remainder without any warning.
- **Warning on the spot:** a warning that touches the value that stayed readable.
- **Harmless term:** a technical term that has to stay readable.

## v14.2.4 on unseen sources

**This is the number to go by.** Set S: 864 short logs from 72 made-up sources, 720 of them with sensitive values, together 5,682 values. Measured once with GLiNER on commit `418ea59`, as plain text. The set is harder than the sets before it: it holds many names of companies inside names of rules, groups and agents, and many companies with the name of an ordinary word, such as `Rust` or `Kern`. The intervals use whole sources as the unit.

| Measure | v14.1 | v14.2.2 | v14.2.3 | v14.2.4 | Goal against v14.1 | Met |
| --- | --- | --- | --- | --- | --- | --- |
| Values completely hidden | 80.7% | 86.4% | 87.3% | **90.0%** (87.6 - 92.4) | Not lower for any type | Yes, except persons: 1 of 582 missed, none in v14.1 |
| Logs in which something stayed readable | 73.9% | 61.0% | 58.8% | **47.5%** (39.6 - 55.1) |  |  |
| Logs with a remainder and no warning | 265 | 198 | 233 | **166** of 720 | At most half | **No** |
| Missed values with a warning on the spot | 29.6% | 31.7% | 23.9% | **28.3%** (23.0 - 33.2) | At least 60% | **No** |
| Status "ready" with a remainder | 265 of 428 | 0 of 0 | 0 of 0 | **0 of 0** | At most 5% | Undetermined, no log was "ready" |
| Technical context kept | 90.1% | 95.6% | 96.7% | **96.7%** | At most 0.5 points lower | Yes |
| False warnings | 173 | 411 | 296 | **307** | Not more than v14.1 | **No** |
| Harmless terms masked | 9.9% | 4.4% | 3.3% | **3.3%** (2.0 - 4.8) | At most 6% | Yes |
| Harmless terms reported | 2.3% | 4.3% | 3.1% | **3.0%** | At most 10% | Yes |

Against v14.2.3, 155 more values are hidden and none was lost.

| Type | Values | v14.1 | v14.2.2 | v14.2.3 | v14.2.4 |
| --- | --- | --- | --- | --- | --- |
| Companies inside a longer name | 149 | 31.5% | 17.4% | 13.4% | **63.8%** |
| Domains inside a longer name | 9 | 0 of 9 | 0 of 9 | 0 of 9 | **9 of 9** |
| Other companies | 743 | 79.9% | 76.7% | 75.9% | **82.8%** |
| Other domains | 711 | 93.4% | 94.9% | 94.9% | **97.7%** |
| Hosts | 1,328 | 54.6% | 73.5% | 77.5% | 77.5% |
| Accounts | 752 | 76.9% | 91.5% | 92.3% | 92.3% |
| Persons | 582 | 100% | 99.8% | 99.8% | 99.8% |
| IP addresses | 1,043 | 98.8% | 98.8% | 98.8% | 98.8% |
| Email and MAC addresses | 365 | 100% | 100% | 100% | 100% |

**What still stays:** companies that are an ordinary word, companies that no other line gives away, and hosts of two parts such as `42703_JQH_graniet`.

**With the companies entered as customer names**, without GLiNER, all 677 names that stand alone are masked, and all 215 that touch a letter, a digit, a hyphen or an underscore. Without that list it is 459 and 134. This was measured after the set was opened, with the final code.

**Changes after this measurement.** It was decided beforehand that the detection would stay as it was. That was not kept for one defect, so set S is regression material from here on and the table above keeps the first figures.

- An IPv4 address right behind three dots, as in `203.0.113.1[a]...203.0.113.2[b]` in IPsec logs, stayed readable without a warning. Every version since v14.1 has this defect.
- A company in front of `::` or in `<name|7>` was not masked, but did give a warning.
- One company could get two labels, in 26 logs. That is now 2. This does not change what is masked.

With these changes 90.3% of the values are hidden, and all IP addresses. 17 more values are hidden and none was lost. Nothing else changed on set S. On the sets R, Q, P, O, N, M, L and the Codex set not one value, harmless term or status changed by them.

### v14.2.4 on known sets

None of the older sets holds a known company inside a longer name, so they could not show the defect that this version repairs. They only show that nothing got worse. With GLiNER, on the final code:

| Set | Hidden, v14.2.3 and v14.2.4 | Silent logs | False warnings | "Ready" with a remainder | Values lost |
| --- | --- | --- | --- | --- | --- |
| R | 95.5% and 95.6% | 27 and 23 | 81 and 81 | 2 of 30 and 0 of 30 | 0 |
| Q | 93.9% and 93.9% | 18 and 18 | 60 and 60 | 0 of 19 | 0 |
| P | 94.8% and 94.8% | 15 and 15 | 42 and 46 | 0 of 35 | 0 |
| O | 94.6% and 94.6% | 24 and 24 | 58 and 58 | 0 of 9 | 0 |
| N | 95.2% and 95.2% | 18 and 18 | 50 and 50 | 0 of 19 | 0 |
| M | 95.4% and 95.4% | 27 and 27 | 68 and 68 | 0 of 2 | 0 |
| L | 96.5% and 96.5% | 20 and 20 | 47 and 47 | 0 of 18 | 0 |
| Codex | 97.5% and 97.5% | 12 and 12 | 8 and 8 | 0 of 78 | 0 |

One more harmless term is masked, on set N.

## v14.2.3 on unseen sources

Set R: 864 short logs from 72 made-up sources, 720 of them with sensitive values, together 2,359 values and 1,117 harmless terms. Measured once with GLiNER on commit `9bf66df`, as plain text. It was decided beforehand that this would be the last set, whatever the outcome. The intervals use whole sources as the unit.

| Measure | v14.1 | v14.2 | v14.2.1 | v14.2.2 | v14.2.3 | Goal against v14.1 | Met |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Values completely hidden | 75.1% | 86.9% | 88.9% | 92.2% | **95.5%** (93.1 - 97.3) | Not lower for any type | Yes |
| Logs in which something stayed readable | 53.6% | 31.9% | 28.5% | 21.0% | **12.4%** (8.3 - 16.5) |  |  |
| Logs with a remainder and no warning | 206 | 110 | 67 | 51 | **27** of 720 | At most half | Yes |
| Missed values with a warning on the spot | 29.8% | 35.6% | 52.9% | 56.2% | **60.7%** (50.0 - 69.7) | At least 60% | Yes, just |
| Status "ready" with a remainder | 192 of 509 | 5 of 59 | 3 of 26 | 1 of 27 | **2 of 30** | At most 5% | **No**, 6.7% |
| Technical context kept | 82.8% | 93.2% | 92.1% | 92.2% | **93.7%** | At most 0.5 points lower | Yes |
| False warnings, on 1,845 lines | 85 | 113 | 182 | 166 | **81** | Not more than v14.1 | Yes |
| Harmless terms masked | 17.2% | 6.8% | 7.9% | 7.8% | **6.3%** (4.3 - 8.6) | At most 6% | **No**, just short |
| Harmless terms reported | 6.3% | 8.8% | 9.6% | 6.1% | **4.8%** | At most 10% | Yes |

In numbers: v14.2.2 missed 185 values and pointed at 104 of them, v14.2.3 misses 107 and points at 65. Without a warning on the spot there were 81 and now 42. Of the 103 values that both versions miss, v14.2.2 points at 53 and v14.2.3 at 63. 82 more values are hidden and 4 no longer are, all four names of hosts.

**The two wrong "ready" results:** both logs come from one source, an XML message of a personnel department. The personnel number is in an attribute `nummer` of an element with a word for a colleague. The name of the person is hidden, the number is not. v14.2.2 made the same mistake in one of the two. It was not repaired, because the detection stayed closed after this measurement. In one log without sensitive values v14.2.2 refused the output, because masking would have broken the structure. That no longer happens.

| Type | v14.1 | v14.2 | v14.2.1 | v14.2.2 | v14.2.3 |
| --- | --- | --- | --- | --- | --- |
| Hosts | 49.5% | 77.0% | 77.5% | 81.7% | 88.7% |
| Accounts | 52.9% | 71.8% | 77.7% | 87.5% | 94.0% |
| Persons | 97.0% | 97.6% | 99.8% | 99.8% | 99.8% |
| Organizations | 96.6% | 97.2% | 98.7% | 98.7% | 99.1% |
| IP, MAC, email and domain | 97.0% to 100% | 100% | 100% | 100% | 100% |

Without GLiNER, on the same logs: 93.4% hidden, 33 logs with a silent remainder, a warning on the spot for 65.8%, 2 of 29 wrongly "ready" and 4.4 false warnings per 100 lines. v14.2.2 had 89.1%, 64, 57.4%, 1 of 26 and 9.4. Packed in JSON, JSON in JSON and CSV, 93.2% to 93.5% of the values are hidden. No file was damaged.

**Two things changed after this measurement, and neither changes the outcome on set R:**

- Names of columns now also stay in tables that are packed twice (commit `11cdedf`). The Codex set showed that six of the 21 headers still went wrong there.
- Lines are read without a pattern (commit `913ee15`). On one line of more than 16 million characters processing could stop with an error, depending on what the same process had done before. v14.2.2 has the same defect.

The output of all 864 logs of set R is the same before and after these changes, without GLiNER also in every packing. With GLiNER all results per value are the same. That also holds for the Codex set, except for the six repaired headers.

### By category, rules alone and with models

The same 864 logs of set R, with the final code of v14.2.3. Measured on 2 January 2027.

| Category | Values | Rules alone: P / R / F1 | + built-in models: P / R / F1 | + GLiNER: P / R / F1 | Hidden under any label, with GLiNER |
| --- | --- | --- | --- | --- | --- |
| Hosts | 644 | 91.3 / 81.7 / 86.2 | 90.8 / 81.7 / 86.0 | 91.1 / 82.3 / 86.5 | 88.7% |
| Accounts | 497 | 85.1 / 90.7 / 87.8 | 84.9 / 90.7 / 87.7 | 83.4 / 88.9 / 86.1 | 94.0% |
| Persons | 496 | 79.8 / 86.3 / 82.9 | 79.9 / 93.5 / 86.2 | 76.4 / 94.2 / 84.4 | 99.8% |
| Organizations | 319 | 100.0 / 45.5 / 62.5 | 83.4 / 58.0 / 68.4 | 80.5 / 60.8 / 69.3 | 99.1% |
| Domains | 66 | 100.0 / 60.6 / 75.5 | 97.6 / 60.6 / 74.8 | 97.6 / 60.6 / 74.8 | 100.0% |
| IP addresses | 125 | 100.0 / 100.0 / 100.0 | 100.0 / 100.0 / 100.0 | 100.0 / 100.0 / 100.0 | 100.0% |
| Email addresses | 146 | 100.0 / 100.0 / 100.0 | 100.0 / 100.0 / 100.0 | 100.0 / 100.0 / 100.0 | 100.0% |
| MAC addresses | 66 | 100.0 / 100.0 / 100.0 | 100.0 / 100.0 / 100.0 | 100.0 / 100.0 / 100.0 | 100.0% |
| **Any, category ignored** | 2359 | 95.9 / 88.6 / 92.1 | 94.5 / 93.4 / 94.0 | 93.5 / 95.5 / 94.4 | 95.5% |

- **Match:** a mask of the same category that covers the whole value counts as found (recall). A mask that touches a value of its own category counts as right (precision). In the last row the category does not matter.
- **Models:** the two built-in models with a threshold of 0.45, and `gliner_medium-v2.5` with 0.52. The answers of GLiNER were computed with the real model and then reused.
- **Domains** look bad because a machine name with its domain often gets one label for both. The value is hidden all the same.
- **Hardware** does not influence these numbers. Times per text for this set were not recorded.
- **Status of the set:** it was opened after its first measurement, only to name errors. It was not used for tuning.

### All first measurements of this version

Every set was measured once before it was opened. M to Q were then used to learn from. So the numbers in each row belong to an intermediate version, not to the final code.

| Set | Commit | Hidden, v14.2.2 and new | Silent logs | Warning on the spot | False warnings, v14.1, v14.2.2 and new | Terms masked | "Ready" with a remainder |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M | `03ed137` | 84.9% and 88.5% | 78 and 78 | 47.5% and 43.3% | 127, 265 and 122 | 8.9% | 0 of 4 |
| N | `16e5151` | 86.7% and 91.7% | 89 and 66 | 45.2% and 40.4% | 62, 128 and 59 | 7.8% | 0 of 21 |
| O | `7544660` | 82.9% and 88.0% | 116 and 92 | 39.9% and 44.4% | 67, 86 and 79 | 4.0% | 0 of 7 |
| P | `4704c8c` | 88.9% and 92.7% | 61 and 38 | 53.2% and 59.9% | 87, 112 and 40 | 5.2% | 0 of 35 |
| Q | `e4ca196` | 84.2% and 89.9% | 97 and 70 | 54.1% and 53.4% | 79, 218 and 86 | 8.4% | 0 of 21 |
| R | `9bf66df` | 92.2% and 95.5% | 51 and 27 | 56.2% and 60.7% | 85, 166 and 81 | 6.3% | 2 of 30 |

**The share of missed values that get a warning on the spot varies a lot per set.** Only on R did it reach 60%, and the interval there runs from 50 to 70. Expect about 50% to 60% on new sources.

Set K, the last measurement of v14.2.2, was never opened. The final code hides 95.9% there (v14.2.2: 94.3%), with 49 silent logs (60), a warning on the spot for 50.0% (54.8%), 0 of 13 wrongly "ready", 6.8% of the terms masked and 89 false warnings (v14.1: 52, v14.2.2: 112). Three goals were not met there: warnings on the spot, false warnings and harmless terms.

The sets were made by separate Claude agents that were not allowed to read the source code, the reports or other sets. Their starting information did contain the assignment of the user with its priorities. That is no independent party. The sets differ in difficulty, so only compare versions on the same set.

## v14.2.3 on the Codex set

This is known material: the 864 original logs of the final measurement of v14.2.2, with the unchanged scoring script of Codex, new model plans and fresh answers of GLiNER. The output of the earlier versions comes from the data of Codex. Their scores were computed again and are exactly the same. The numbers only guard against regressions and predict nothing about new logs.

| Measure | v14.1 | v14.2 | v14.2.1 | v14.2.2 | v14.2.3 | Goal met |
| --- | --- | --- | --- | --- | --- | --- |
| Values completely hidden, of 2,928 | 72.2% | 83.8% | 86.6% | 89.3% | 97.5% | Yes, per type |
| Logs with a remainder and no warning, of 720 | 366 | 244 | 165 | 129 | 12 | Yes |
| Warning on the spot, of the missed values | 213 of 815 | 143 of 475 | 159 of 393 | 136 of 314 | 60 of 74 | Yes, 81.1% |
| Status "ready" with a remainder | 366 of 523 | 16 of 101 | 5 of 57 | 2 of 54 | 0 of 78 | Yes |
| Technical context kept | 99.2% | 99.7% | 99.6% | 99.2% | 99.4% | Yes |
| False warnings on 1,368 lines | 14 | 17 | 65 | 83 | 8 | Yes |
| Harmless terms masked, of 1,008 | 8 | 3 | 4 | 8 | 6 | Yes |
| Harmless terms reported | 2 | 5 | 41 | 25 | 8 | Yes |
| Changed structure or column name, all 1,512 logs | 75 | 36 | 28 | 21 | 0 |  |

Against v14.2.2, 241 more values are hidden and one was lost: a host of one word behind "kiosk" in a sentence, without a warning. Of the 73 values that both versions miss, v14.2.2 pointed at 29 and v14.2.3 at 60. There are 32 new warnings and one was lost.

Without GLiNER: 96.2% hidden (v14.2.2: 86.8%), 25 silent logs (143), a warning on the spot for 71.4% (40.7%), 0 of 74 wrongly "ready" and 9 false warnings (83).

## v14.2.2 on unseen sources

720 short logs from 72 made-up sources, 600 of them with sensitive values, together 3,846 values and 2,027 harmless terms. Measured once with GLiNER on commit `f16c265`, as plain text. The detection was not changed after this measurement. The intervals use whole sources as the unit.

| Measure | v14.1 | v14.2 | v14.2.1 | v14.2.2 | Goal against v14.1 | Met |
| --- | --- | --- | --- | --- | --- | --- |
| Values completely hidden | 70.5% | 84.7% | 90.4% | **94.3%** (92.1 - 96.0) | Not lower for any type | Yes |
| Logs in which something stayed readable | 67.3% | 48.8% | 34.5% | **25.7%** (20.5 - 30.8) |  |  |
| Logs with a remainder and no warning | 41.7% | 29.3% | 15.5% | **10.0%** (7.4 - 13.1) | At most half | Yes |
| Missed values with a warning on the spot | 15.9% | 27.6% | 44.7% | **54.8%** (43.5 - 63.5) | At least 60% | **No** |
| Status "ready" with a remainder | 237 of 420 | 5 of 19 | 1 of 10 | **0 of 11** | At most 5% | Yes, on few logs |
| Technical context kept | 71.4% | 85.0% | 85.0% | **91.5%** | At most 0.5 points lower | Yes |
| False warnings per 100 lines | 2.3 | 4.6 | 6.9 | **4.9** (2.9 - 7.2) | Not more than v14.1 | **No** |
| Harmless terms masked | 30.1% | 16.4% | 16.3% | **9.1%** (6.5 - 11.7) | At most 6% | **No** |
| Harmless terms reported | 2.0% | 4.4% | 6.3% | **4.6%** | At most 10% | Yes |

In numbers: v14.2.1 missed 371 values and pointed at 166, v14.2.2 misses 219 and points at 120. Without a warning on the spot there were 205 and now 99. Of the 215 values that both versions miss, v14.2.1 points at 87 and v14.2.2 at 116. So the check itself got better, and not only the denominator smaller. Against v14.2.1, 156 more values are hidden and 4 no longer are. False warnings went from 160 to 113 on 2,328 lines.

| Type | v14.1 | v14.2 | v14.2.1 | v14.2.2 |
| --- | --- | --- | --- | --- |
| Hosts | 61.9% | 87.3% | 87.9% | 90.9% |
| Accounts | 46.6% | 73.9% | 80.4% | 89.5% |
| Persons | 74.3% | 75.3% | 94.1% | 97.3% |
| Organizations | 92.3% | 95.3% | 97.7% | 99.1% |
| IP, MAC, email and domain | 98.9% to 100% | 98.9% to 100% | 100% | 100% |

Without GLiNER, on the same logs: 92.4% hidden, 68 logs with a silent remainder, a warning on the spot for 56.8% and 6.2 false warnings per 100 lines. v14.2.1 had 85.6%, 109, 44.9% and 8.5.

Packed in JSON, JSON in JSON and CSV, measured without GLiNER, 91.7% to 92.3% of the values are hidden. v14.2.2 damaged no file. v14.2.1 damaged 4 of the 720 in JSON.

### Two earlier sets

Before this measurement two other new sets were each measured once and then opened to learn from. They are regression sets now.

| Set | Commit | Hidden, v14.2.1 and v14.2.2 | Silent logs | Warning on the spot | False per 100 lines |
| --- | --- | --- | --- | --- | --- |
| I, 640 logs, many accounts of digits only | `af055d6` | 84.6% and 88.8% | 132 and 98 | 24.2% and 31.7% | 7.0 and 8.2 |
| J, 864 logs | `4e8ce62` | 85.6% and 87.4% | 144 and 115 | 32.6% and 42.8% | 7.1 and 6.6 |

The sets were made by separate Claude agents that were not allowed to read the source code, the reports or other sets. That is no independent party. The sets differ in difficulty, so only compare versions on the same set.

## v14.2.2 on the Codex set

This is known material: the 864 original logs of the final measurement of v14.2.1, scored again with the unchanged script of Codex and fresh answers of GLiNER. The numbers only guard against regressions and predict nothing about new logs.

| Measure | v14.1 | v14.2 | v14.2.1 | v14.2.2 |
| --- | --- | --- | --- | --- |
| Values completely hidden, of 2,280 | 77.3% | 92.6% | 95.4% | 99.2% |
| Logs with a remainder and no warning, of 720 | 277 | 116 | 57 | 4 |
| Warning on the spot, of the missed values | 80 of 517 | 38 of 169 | 42 of 106 | 14 of 18 |
| Status "ready" with a remainder | 275 of 626 | 12 of 211 | 1 of 122 | 0 of 129 |
| False warnings on 1,368 lines | 77 | 35 | 62 | 2 |
| Harmless terms masked, of 1,008 | 83 | 39 | 39 | 4 |
| Harmless terms reported | 77 | 35 | 62 | 2 |
| Files with a damaged structure, in 648 packings | 15 | 18 | 3 | 0 |

All eight types are equal to or higher than in v14.1. Against v14.2.1, 88 more values are hidden and none was lost.

## v14.2.1 on unseen sources

720 short logs from 72 made-up sources, 620 of them with sensitive values, together 3,155 values and 1,395 harmless terms. Measured once with GLiNER on commit `bbf1a55`, as plain text. The intervals use whole sources as the unit.

| Measure | v14.1 | v14.2 | v14.2.1 | Goal against v14.1 | Met |
| --- | --- | --- | --- | --- | --- |
| Recall, value completely hidden | 73.1% | 82.4% | **87.3%** (85.4 - 89.1) | Not lower for any type | Yes |
| Documents in which something stayed readable | 66.1% | 52.9% | **42.9%** (37.6 - 48.0) |  |  |
| Documents with a silent remainder | 36.0% | 32.1% | **19.4%** (15.3 - 23.6) | At most half | **No**, just short |
| Remaining values that a warning points at | 22.8% | 19.5% | **31.1%** (26.0 - 37.6) | At least 60% | **No** |
| Status "ready" with a remainder | 211 of 376 | 2 of 6 | **0 of 1** | At most 5% | Yes, on one document |
| Context kept | 62.0% | 85.9% | **85.3%** | At most 0.5 points lower | Yes |
| Harmless terms masked | 38.0% | 14.1% | **14.7%** | At most 6% | **No** |
| Harmless terms reported | 5.4% | 5.8% | **9.1%** | At most 10% | Yes |
| False warnings per 100 lines | 6.7 | 7.1 | **12.5** (8.5 - 17.6) | Not more than v14.1 | **No** |

| Type | v14.1 | v14.2 | v14.2.1 |
| --- | --- | --- | --- |
| Hosts | 66.6% | 81.8% | 83.1% |
| Accounts | 52.5% | 78.3% | 85.0% |
| Persons | 71.2% | 73.8% | 81.5% |
| Organizations | 74.8% | 81.0% | 91.0% |
| MAC | 86.7% | 85.3% | 86.7% |
| IP, email and domain | 96% to 100% | 98% to 100% | 99% to 100% |

Packed as JSON in JSON, v14.2 broke the inner level in 16 of the 720 logs. v14.2.1 broke none.

**The detection was still changed after this measurement.** Many needless warnings on programs and metrics are gone, and names such as `Bos, J.` and `Vlier Beveiliging b.v.` are masked as a whole. On the same set that gives a recall of 91.2%, 13.4% silent documents, 42.3% pointed at and 9.3 false warnings per 100 lines. That set is used up by then and no longer counts as evidence. So for the final version there is no measurement on unseen logs.

An earlier set of 660 logs, measured once on commit `fa5f330`, showed that the first repair of the final check mostly fitted the known examples: 27.1% pointed at against 23.9% in v14.2, while the same code reached 76.9% on the Codex set.

## v14.2.1 on the Codex set

This set was the independent final measurement of v14.2 and was then used for tuning. So the numbers of v14.2.1 only guard against regressions. 5,568 logs in four forms, with GLiNER.

| Measure | v14.2, measured by Codex | v14.2.1, known material |
| --- | --- | --- |
| Recall | 91.8% | 98.4% |
| Documents with a remainder | 20.2% | 4.2% |
| Silent documents | 14.5% | 0.7% |
| Remaining values pointed at | 22.7% | 80.0% |
| Status "ready" with a remainder | 8 of 506 | 0 of 500 |
| Logs with damaged nested JSON | 96 | 0 |

## v14.2 on unseen sources

600 short logs from 50 sources, each in four forms: plain text, JSON, JSON in JSON and CSV. 5,172 sensitive values and, per form, 802 harmless technical terms that look like a name. Measured once with GLiNER, on commit `adf56af`. The intervals use whole sources as the unit.

| Measure | v14.1 | v14.2 | Goal | Met |
| --- | --- | --- | --- | --- |
| Documents with a silent remainder: something readable and no warning at all | 25.8% (21.6 - 29.4) | **8.2%** (5.8 - 10.7) | At most half of v14.1 | Yes |
| Remaining values that a warning points at | 28.8% (24.0 - 33.7) | **44.4%** (34.6 - 56.1) | At least 60% | **No** |
| Documents with status "ready" that still have a remainder | 34.0% (29.1 - 38.9) | **4.1%** (0.0 - 7.7) | At most 5% | Yes |
| Recall, value completely hidden | 77.1% (73.8 - 80.4) | **92.3%** (90.1 - 94.3) | Not lower for any type | Yes |
| Context kept | 81.0% (78.7 - 83.1) | **92.7%** (91.0 - 94.3) | At most 0.5 points lower | Yes |
| Harmless terms masked | 32.3% (29.1 - 35.6) | **11.3%** (8.7 - 14.0) | At most 6% | **No** |
| Harmless terms reported | 3.4% | 3.2% (2.1 - 4.7) | At most 10% | Yes |
| False warnings per 100 lines | 8.7 | 4.8 (3.4 - 6.6) | Not more than v14.1 | Yes |

| Type | v14.1 | v14.2 |
| --- | --- | --- |
| Hosts | 62.8% | 87.8% |
| Accounts | 64.9% | 87.9% |
| Organizations | 85.5% | 93.8% |
| Persons | 91.4% | 98.1% |
| IP, MAC, domain and email | 100% | 100% |

- In 15.8% of the documents something stayed readable, in v14.1 in 42.9%.
- v14.2 hid 875 more values and left 87 that v14.1 did hide, spread over the four forms.
- Without GLiNER, plain text: a recall of 90.6% against 71.5% in v14.1.
- Only 3% of the documents still get the status "ready". The others have a line or a field that Log Masker does not fully know.

**The detection was still changed after this measurement**, for the two missed goals. For that last version there is no measurement on unseen logs. On the same set it now reaches a recall of 96.8%, 46.3% pointed at and 6.2% masked terms, but that set is used up and no longer counts as evidence. Expect numbers close to the table above on new sources.

An earlier set of 576 logs, measured once on commit `46e6d18`, looked worse: silent remainders went from 27.1% to 16.6%, 21.4% was pointed at, and 19.6% of the documents with status "ready" still had a remainder. The causes were then repaired. That difference shows how much the outcome depends on the chosen logs.

**Limit of these measurements:** the sets were made by separate Claude agents that did not know the source code and the plans. That is no independent party. The independent measurement of v14.2 was done by Codex, see above.

## v14.2 on known sets

These sets were used during development. They guard against regressions and predict nothing for new sources. With GLiNER, plain text.

| Set | Recall v14.1 | Recall v14.2 | Silent documents v14.1 | Silent documents v14.2 |
| --- | --- | --- | --- | --- |
| Codex review of v14.1, 384 logs | 84.0% | 100% | 28 | 0 |
| Holdout of v14.1, 200 logs | 88.8% | 94.6% | 59 | 24 |
| Claude review of v14, 336 logs | 99.8% | 99.9% | 9 | 6 |
| Set of v14, 160 logs | 100% | 100% | 0 | 0 |

On ten sets together 3 values are lost that v14.1 did hide. They are three names of hosts such as `obsidian-04`, and two of them give a warning.

## v14.1 on unseen sources

The 20 sources were written after the detection of v14.1 was fixed (commit `ec6932e`). The set was then frozen and not used for tuning. After the measurement an error with JSON was repaired, see below. A second measurement on the final version gave exactly the same numbers. 200 documents, 2,830 sensitive values and 1,400 values that have to stay readable.

| Measure, with GLiNER | v14.0 | v14.1 |
| --- | --- | --- |
| Documents that still held something sensitive | 63.5% (56.5 - 70.0) | **53.5%** (46.5 - 61.0) |
| Of those without any warning, of all documents | 39.0% (32.5 - 45.5) | **29.5%** (23.5 - 36.0) |
| Recall, value completely hidden | 80.8% (78.1 - 83.4) | 88.8% (87.0 - 90.6) |
| Precision | 78.4% (75.9 - 81.1) | 87.7% (85.5 - 89.9) |
| F1 | 79.6% | 88.3% |
| Exact borders | 75.4% | 84.6% |
| Right type | 77.0% | 87.4% |
| Context kept | 84.2% (81.3 - 87.1) | 97.0% (95.3 - 98.6) |

Without GLiNER, so with the HTML file alone, the recall is 83.3%, and something stays in 66.5% of the documents.

So with an unknown log format at least one value stayed readable in more than half of the documents. Most of them are names of organizations in project names, hosts and accounts without a recognizable field, and names in exported chats.

The sources: Kubernetes audit, Google Cloud audit, IIS, pfSense, SonicWall, Sophos, HAProxy, NPS/RADIUS, SentinelOne, Proofpoint, Salesforce, PostgreSQL, Citrix, GitLab, PowerShell transcripts, Java errors, a WhatsApp export, Jira, mail threads and Windows DNS.

## The same logs, packed in JSON

Many systems pass on a log line as a text in JSON: `{"message":"...\nUser: ..."}`. None of the sets above has that form. A test with randomly damaged input showed that Log Masker handled it badly. So the 200 documents were also measured packed, without GLiNER.

| Measure, without GLiNER | Plain text, v14.1 | In JSON, v14.0 | In JSON, v14.1 |
| --- | --- | --- | --- |
| Recall | 83.3% | 53.2% | 82.3% |
| Documents with a remainder | 66.5% | 91.5% | 71.0% |
| Refused documents of the 200 | 0 | 37 | 0 |

The repair was developed on the known set. The first measurement of this packed set gave 77.4% and was one of the reasons to look further. So this is no independent measurement.

## v14.1 on known sets

The detection was tuned on these documents. The numbers guard against regressions and predict nothing for new sources.

| Set, with GLiNER | Recall v14.0 | Recall v14.1 | Precision v14.0 | Precision v14.1 | Documents with a remainder v14.0 | Documents with a remainder v14.1 |
| --- | --- | --- | --- | --- | --- | --- |
| Review, 336 documents | 88.9% | 99.8% | 83.5% | 97.5% | 53.6% | 3.3% |
| Set of v14, 160 documents | 95.7% | 100% | 85.0% | 94.7% | 29.4% | 0% |

## v14 on unseen sources

The eight sources were written after the rules of v14 were done, measured once and not used for tuning: Zeek, Check Point, Exchange message trace, ESXi, MySQL audit, Veeam, Teams and handover notes. 160 documents, 1,320 sensitive values (`second`, seed 42).

| Measure | v11, without Python | v14, without Python | v14 with GLiNER |
| --- | --- | --- | --- |
| Recall, value completely hidden | 80.0% (75.8 - 83.8) | 89.3% (87.0 - 91.8) | 95.7% (94.5 - 96.8) |
| Precision | 87.4% | 88.8% | 85.1% |
| F1 | 83.5% | 89.0% | 90.1% |
| Right type | 50.2% | 65.4% | 66.2% |
| Documents without a leak | 48.8% | 58.1% | 70.6% (63.7 - 78.1) |
| Context kept | 79.3% | 79.3% | 69.1% (60.7 - 76.0) |

So with an unknown log source at least one value stayed visible in almost 3 of 10 documents, mostly names in chat messages and accounts without a field name. GLiNER finds more, but also masks harmless text more often.

## Earlier baseline, v13

Measured before anything was changed for these sources. The set has CloudTrail, Okta, Office 365, Suricata, Postfix, Apache, auditd, DHCP, GlobalProtect, PowerShell, Zscaler, Kerberos, and Dutch and English tickets. 78 documents, 769 sensitive values (seed 9001).

| Measure | v11, without Python | v13, without Python | v13, all models |
| --- | --- | --- | --- |
| Recall, value completely hidden | 65.5% (55.1 - 74.0) | 86.0% (81.0 - 91.3) | 89.2% (85.1 - 94.2) |
| Precision | 76.5% | 77.6% | 73.6% |
| F1 | 70.6% | 81.6% | 80.7% |
| Right type | 54.5% | 80.2% | 80.2% |
| Documents without a leak | 29.5% | 61.5% | 65.4% |

For v11, processing that stopped counts as not masked.

Always check unknown sources by hand.

### After the changes

The gaps that were found were then closed. On the same kinds of documents the recall without Python is 99.9% (168 documents, seed 101). That number guards against regressions and says nothing about new sources.

## Models compared on free text

46 synthetic tickets in Dutch and English (seed 555), on an Intel i7-9750H with 6 threads. Measured next to the built-in models. The differences between the GLiNER variants are within the margin of error.

| Model | Recall | Precision | Time per text |
| --- | --- | --- | --- |
| Built-in only | 93.8% | 92.0% |  |
| + spaCy en_core_web_lg | 100% | 75.2% | 1 ms |
| + GLiNER medium v2.5 (chosen) | 100% | 92.1% | 60 ms |
| + GLiNER medium v2.5, int8 | 93.8% | 92.0% | 60 ms |
| + gliner_multi_pii-v1 | 99.2% | 92.2% | 54 ms |

In an earlier comparison spaCy and GLiNER together gave no higher recall than GLiNER alone. The int8 variant found nothing extra and was not faster. Numbers per category and F1 were not recorded for this comparison.

## Speed

v14.2.4 against v14.2.3, without GLiNER, one after the other on the same computer. One measurement per file.

| Input | v14.2.3 | v14.2.4 |
| --- | --- | --- |
| 30,000 lines of syslog, repetitive, 2.9 MB | 9.9 s | 10.1 s |
| 1,200 lines, every line different | 16.2 s | 16.1 s |
| One line of JSON with 6,000 records, 586 KB | 2.8 s | 2.9 s |
| 6,000 lines with JSON in JSON, 1 MB | 6.2 s | 6.4 s |
| CSV with 4,000 cells of three lines | 2.6 s | 2.7 s |

These were measured before the last small repairs. 8,000 lines with 3,000 different companies take 11.3 s (v14.2.3: 11.8 s).

### v14.2.3 against v14.2.2

v14.2.3 against v14.2.2, without GLiNER, analysis and final check together, one after the other on the same computer. One measurement per file.

| Input | v14.2.2 | v14.2.3 |
| --- | --- | --- |
| 30,000 lines of syslog, repetitive, 2.9 MB | 7.7 s | 10.3 s |
| 1,200 lines, every line different | 16.4 s | 16.3 s |
| One line of JSON with 6,000 records, 586 KB | 2.7 s | 3.0 s |
| 6,000 lines with JSON in JSON, 1 MB | 5.4 s | 6.7 s |
| CSV with 4,000 cells of three lines | 2.4 s | 3.0 s |

So v14.2.3 is up to 34% slower. A log file of 18 MiB with 186,358 lines takes 89 seconds.

### v14.2.2 against v14.2.1

With the command line, one after the other on the same computer. One measurement per file, total time including loading.

| Input | v14.2.1 | v14.2.2 |
| --- | --- | --- |
| 30,000 lines of syslog, repetitive, 2.9 MB | 6.4 s | 7.4 s |
| 1,200 lines, every line different | 16.0 s | 16.2 s |
| One line of JSON with 6,000 records, 586 KB | 2.2 s | 2.6 s |
| 6,000 lines with JSON in JSON, 1 MB | 4.1 s | 4.9 s |
| CSV with 4,000 cells of three lines | 1.6 s | 2.0 s |
| With GLiNER: 300 lines, every line different | 38.6 s | 38.9 s |
| With GLiNER: 1,500 lines with JSON in JSON | 15.9 s | 16.0 s |

With GLiNER about 13 seconds go to loading the model. In all measurements 100% of the lines was read.

### v14.2.1 against v14.2

Without GLiNER, analysis and final check together, measured in turns:

| Input | v14.2 | v14.2.1 |
| --- | --- | --- |
| 40,000 lines of syslog, 6 MB | 10.8 s | 11.8 s |
| 12,000 lines with JSON in JSON, 1.6 MB | 7.0 s | 8.9 s |
| One JSON document with 9,000 nested messages, 1.2 MB | 5.3 s | 6.9 s |
| One line of 100 KB with 17,000 colons | 66.7 s | 3.2 s |

### v14.2 against v14.1

v14.2 is slower than v14.1, because the models now also read packed messages and there are more rules. Command line without GLiNER, one measurement per file while other work was running. Look at the difference, not at the absolute time.

| Input | v14.1 | v14.2 | Peak v14.1 | Peak v14.2 |
| --- | --- | --- | --- | --- |
| 100,000 lines, very repetitive | 15.8 s | 20.1 s | 843 MB | 758 MB |
| 100,000 lines of JSON | 19.7 s | 31.3 s | 1075 MB | 1462 MB |
| 50,000 lines from Docker, every message in JSON | 20.9 s | 33.9 s | 638 MB | 713 MB |
| 3,000 lines, every line different | 29.1 s | 31.2 s | 363 MB | 333 MB |

### Earlier measurements

Without GLiNER, on a laptop with an Intel i7-9750H. It is the command line, unless it says browser. Both versions were measured in turns while another long measurement was running. So look at the difference and not at the absolute time.

| Input | v14.0 | v14.1 | Peak v14.0 | Peak v14.1 |
| --- | --- | --- | --- | --- |
| 10,000 lines, very repetitive | 3.2 s | 2.6 s | 466 MB | 383 MB |
| 100,000 lines, very repetitive | 26.5 s | 17.3 s | 836 MB | 916 MB |
| 300,000 lines, very repetitive | 106.0 s | 114.4 s | 1133 MB | 1186 MB |
| 100,000 lines of CSV | 12.6 s | 11.8 s | 671 MB | 576 MB |
| 100,000 lines of JSON | 35.9 s | 19.7 s | 872 MB | 1157 MB |
| 50,000 lines from Docker, every message in JSON | 21.9 s | 20.3 s | 767 MB | 921 MB |
| 10,000 lines, every line different | 166.5 s | 154.5 s | 372 MB | 329 MB |
| 300,000 lines, very repetitive, in the browser | 58.5 s | 69.0 s | 1638 MB | 1934 MB |
| 10,000 lines, every line different, in the browser | 119.3 s | 107.4 s | 448 MB | 461 MB |

The app now keeps the whole analysis, so choices do not need a new scan. With 300,000 lines in the browser that takes more memory, and v14.1 was slower than v14.0 in all three measurements.

Text in which every line is different stays slow: about 12 ms per line. GLiNER adds about 0.1 second per different line.

## Measure it yourself

```sh
node eval/generate.mjs 101 168 > documents.jsonl
node eval/generate.mjs 42 160 second > unknown.jsonl
node eval/score.mjs documents.jsonl --misses
node eval/score.mjs documents.jsonl --python .
```

Every line in the file is a document: `{"id","source","lang","log","spans":[{"type","start","end"}]}`. The type `KEEP` marks text that has to stay readable. These scripts are in the repository and not in the download.

## Needed for an independent measurement

1. Someone outside the development collects and keeps the test set.
2. Two people label it independently and put differences to a third.
3. Customers and log templates are not in both the development set and the test set.
4. Thresholds are fixed before the measurement. After it is used for a change, the set is no longer a test set.
