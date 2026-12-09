$ErrorActionPreference = 'Stop'
$r = Get-Content (Join-Path $PSScriptRoot 'results.json') -Raw | ConvertFrom-Json
Add-Type -AssemblyName System.Windows.Forms.DataVisualization
$c = New-Object System.Windows.Forms.DataVisualization.Charting.Chart
$c.Width = 900
$c.Height = 480
$a = $c.ChartAreas.Add('metrics')
$a.AxisY.Minimum = 0
$a.AxisY.Maximum = 100
$a.AxisY.Title = 'Percent of labelled batches'
$c.Titles.Add('BB84 simulation | 1,080 evaluated batches') | Out-Null
$c.Legends.Add('Rules') | Out-Null
$lines = @('# Measured results','','## Simulated BB84 batches','','| Rule | TP | FP | FN | TN | Accuracy | Precision | Recall | F1 | False-positive rate | Runs detected / 24 | Median batches to first alert in detected runs |','|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|')
foreach ($rule in 'threshold','forest','combined') {
    $m = $r.summary.$rule
    $s = $c.Series.Add($rule)
    $s.ChartType = 'Column'
    foreach ($metric in 'precision','recall','f1','fpr') {
        $s.Points.AddXY($metric, 100 * $m.$metric) | Out-Null
    }
    $lines += '| {0} | {1} | {2} | {3} | {4} | {5:P2} | {6:P2} | {7:P2} | {8:P2} | {9:P2} | {10} | {11} |' -f $rule,$m.tp,$m.fp,$m.fn,$m.tn,$m.accuracy,$m.precision,$m.recall,$m.f1,$m.fpr,$m.detected_runs,$m.median_batches_to_alert
}
$c.SaveImage((Join-Path $PSScriptRoot 'bb84.png'),'Png')
$c.Dispose()
$lines += '', '![Measured BB84 rule performance](research/bb84.png)', '', ('Detector processing took {0:N2} ms median and {1:N2} ms at the 95th percentile. Wall-clock time to display an incident was not measured.' -f $r.median_scoring_ms,$r.p95_scoring_ms), '', '## Reconstructed flow sample', '', '| Seed | Accuracy | Precision | Recall | F1 | False-positive rate | Rows/second including training |','|---:|---:|---:|---:|---:|---:|---:|'
foreach ($f in $r.flows) {
    $lines += '| {0} | {1:P2} | {2:P2} | {3:P2} | {4:P2} | {5:P2} | {6:N0} |' -f $f.seed,$f.accuracy,$f.precision,$f.recall,$f.f1,$f.fpr,$f.rows_per_second
}
$lines += '', ('Environment: {0}, Python {1}, NumPy {2}, SciPy {3}, scikit-learn {4}.' -f $r.environment.platform,$r.environment.python,$r.environment.numpy,$r.environment.scipy,$r.environment.sklearn), '', 'These flow scores apply only to the bundled reconstructed sample. The BB84 forest missed three entire interception runs. Requiring both rules reduced batch recall. See [protocol](METHODOLOGY.md) and [raw observations](research/results.json).'
$lines | Set-Content (Join-Path $PSScriptRoot '../EXPERIMENT_RESULTS.md') -Encoding UTF8
