# RQ3: disclosure leakage

13 controls; empirical prior from 37 complete configs (12 distinct verdict vectors).

## Prior: empirical (H(V) = 2.777 bits)

| policy | outputs | Shannon leak | hidden | min-entropy leak | attack leak | guess X before -> after |
|---|---|---|---|---|---|---|
| full | 12 | 2.777 | 0.0 | 1.209 | 1.122 | 0.4595 -> 1.0 |
| counts | 11 | 2.561 | 0.216 | 1.044 | 1.122 | 0.4595 -> 1.0 |
| threshold:100 | 1 | -0.0 | 2.777 | 0.0 | 0.0 | 0.4595 -> 0.4595 |
| threshold:80 | 1 | -0.0 | 2.777 | 0.0 | 0.0 | 0.4595 -> 0.4595 |

## Prior: independent (H(V) = 10.635 bits)

| policy | outputs | Shannon leak | hidden | min-entropy leak | attack leak | guess X before -> after |
|---|---|---|---|---|---|---|
| full | 1594323 | 10.635 | 0.0 | 5.24 | 1.618 | 0.3258 -> 1.0 |
| counts | 105 | 4.302 | 6.334 | 2.712 | 0.622 | 0.3258 -> 0.5013 |
| threshold:100 | 2 | 0.0 | 10.635 | 0.0 | 0.0 | 0.3258 -> 0.3258 |
| threshold:80 | 2 | 0.0 | 10.635 | 0.0 | 0.0 | 0.3258 -> 0.3258 |
| non_regression_pair | 2 | 0.695 | - | - | - | - |

## Prior: uniform (H(V) = 20.605 bits)

| policy | outputs | Shannon leak | hidden | min-entropy leak | attack leak | guess X before -> after |
|---|---|---|---|---|---|---|
| full | 1594323 | 20.605 | 0.0 | 20.605 | 2.925 | 0.1317 -> 1.0 |
| counts | 105 | 5.392 | 15.212 | 6.714 | 0.111 | 0.1317 -> 0.1422 |
| threshold:100 | 2 | 0.0 | 20.604 | 1.0 | 0.0 | 0.1317 -> 0.1317 |
| threshold:80 | 2 | 0.001 | 20.604 | 1.0 | 0.0 | 0.1317 -> 0.1317 |
| non_regression_pair | 2 | 0.234 | - | - | - | - |
