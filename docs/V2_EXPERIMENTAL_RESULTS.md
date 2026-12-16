# Measured local results

Automatic study 1be7c929fcab49dea651e390. One synthetic original, five issued copies. Labels are sets. An empty result means no association.

|Fixture|Truth|A blind|B references|C probabilistic|
|---|---|---|---|---|
|Single|A|A|A|A|
|Pair|AB|—|AB|AB|
|Trio|ABC|—|ABC|ABC|
|Five|ABCDE|—|—|ABCE|
|Original|—|—|—|—|
|Unrelated|—|—|—|—|

C recovered at least one in 4/4 positive fixtures and exact sets in 3/4. Precision 10/10, recall 10/11, F1 20/21. Family-wise errors 0/6, candidate errors 0/19, false positives 0/2, false negatives 1/11, insufficient or inconclusive results 2/6 and correct rejections 2/2. **0 observed false accusations in 6 evaluated trials** for this study only. The first separate development run produced a false association with B on the A-only fixture, and abstained on five. Do not pool or omit that counterexample.

The automatic pair had 443 recovered and 69 erased symbols and threshold 2.34908. Issued copies had 0 errors over 2560 individual code bits. PSNR ranged from 33.45 to 33.65 dB. Distribution took 3725.87 ms. Release including embedding took 4428.66–12727.63 ms. Blockchain commitments took 704.54–1243.61 ms. The five-block plus genesis JSON history measured 94512 bytes and verification took 181.87 ms. Timings include local machine load.

Guided study 6f8bc01043864cc785b9fcab recovered BCDE on five, AB on two, ABC on three and A on one. The extended evaluation recovered A after masking, abstained on JPEG quality 55 and a 24-row crop, and rejected both controls. Same-source repeats are correlated.

In a separate fault drill the normal and one-offline releases committed. Two offline blocked release. All three validators synchronized to height 2. Changing a disposable root produced an invalid header/linkage/root error.
