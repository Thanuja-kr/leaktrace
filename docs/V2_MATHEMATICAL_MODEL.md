# Mathematical model

Let m be length, N population and c assumed coalition size. Set δ = 1/(10c), a = asin(√δ), θⱼ uniform on [a, π/2 − a], pⱼ = sin² θⱼ. Draw Xᵢⱼ from Bernoulli(pⱼ) independently, redrawing duplicate words. This is a truncated arcsine bias distribution.

For observed bits Y on usable positions U the symmetric score is

Sᵢ = Σⱼ∈U (2Yⱼ − 1)(Xᵢⱼ − pⱼ) / √(|U| pⱼ(1−pⱼ)).

An erased position contributes zero. With no usable bits abstain. Under an independent innocent symbol conditional on its bias, the centered contribution has expectation zero before uniqueness conditioning. Thresholds use simulated maxima, not a Gaussian tail or confidence percentage.

```
assign a new document book before creating any mixture
for each authorized session sign and commit a session-specific binding
for each synthetic fixture extract symbols without the fixture label
score all registered words and apply the independently simulated cutoff
verify support for each candidate, otherwise abstain
only then compare the selected set against ground truth
```

Code generation and scoring cost O(Nm) ignoring rare collisions. B simulations cost O(BNm). DCT cost is linear in pixel count for fixed block size. Reference fitting searches O(N³) subsets up to size three. These choices are experimental. Background on scoring families is available in [Laarhoven and de Weger, Discrete Distributions in the Tardos Scheme, Revisited](https://arxiv.org/abs/1302.1741). No published bound is transferred to this implementation.
