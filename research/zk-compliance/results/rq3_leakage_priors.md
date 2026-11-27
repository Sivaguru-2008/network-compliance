# RQ3b: leakage under a correlated prior, and the prior-independent bound

13 controls, 12 observed templates. exact enumeration over all 3^13 = 1,594,323 verdict vectors.

## Worst case over all priors (deterministic channel: log2 of the number of outputs)

| policy | distinct outputs | max min-entropy leakage (bits) |
|---|---|---|
| full | 1594323 | 20.605 |
| counts | 105 | 6.714 |
| threshold:100 | 2 | 1.0 |
| threshold:80 | 2 | 1.0 |

## Prior: template_eps0.02 (H(V) = 5.599 bits, 1594323 vectors with non-zero probability)

| policy | outputs | Shannon leak | min-entropy leak | attack leak | guess X before -> after |
|---|---|---|---|---|---|
| full | 1594323 | 5.599 | 3.934 | 1.333 | 0.397 -> 1.0 |
| counts | 105 | 4.001 | 3.476 | 1.111 | 0.397 -> 0.8578 |
| threshold:100 | 2 | 0.0 | 0.0 | 0.0 | 0.397 -> 0.397 |
| threshold:80 | 2 | 0.0 | 0.0 | 0.0 | 0.397 -> 0.397 |

## Prior: template_eps0.05 (H(V) = 7.753 bits, 1594323 vectors with non-zero probability)

| policy | outputs | Shannon leak | min-entropy leak | attack leak | guess X before -> after |
|---|---|---|---|---|---|
| full | 1594323 | 7.753 | 4.471 | 1.438 | 0.369 -> 1.0 |
| counts | 105 | 4.389 | 3.502 | 0.899 | 0.369 -> 0.688 |
| threshold:100 | 2 | 0.0 | 0.0 | 0.0 | 0.369 -> 0.369 |
| threshold:80 | 2 | 0.0 | 0.0 | 0.0 | 0.369 -> 0.369 |

## Prior: template_eps0.10 (H(V) = 10.555 bits, 1594323 vectors with non-zero probability)

| policy | outputs | Shannon leak | min-entropy leak | attack leak | guess X before -> after |
|---|---|---|---|---|---|
| full | 1594323 | 10.555 | 5.401 | 1.618 | 0.3259 -> 1.0 |
| counts | 105 | 4.702 | 3.55 | 0.586 | 0.3259 -> 0.4892 |
| threshold:100 | 2 | 0.0 | 0.0 | 0.0 | 0.3259 -> 0.3259 |
| threshold:80 | 2 | 0.0 | 0.0 | 0.0 | 0.3259 -> 0.3259 |

## Prior: template_eps0.25 (H(V) = 16.082 bits, 1594323 vectors with non-zero probability)

| policy | outputs | Shannon leak | min-entropy leak | attack leak | guess X before -> after |
|---|---|---|---|---|---|
| full | 1594323 | 16.082 | 8.501 | 2.18 | 0.2207 -> 1.0 |
| counts | 105 | 5.091 | 3.762 | 0.151 | 0.2207 -> 0.245 |
| threshold:100 | 2 | 0.0 | 0.0 | 0.0 | 0.2207 -> 0.2207 |
| threshold:80 | 2 | 0.0 | 0.001 | 0.0 | 0.2207 -> 0.2207 |
