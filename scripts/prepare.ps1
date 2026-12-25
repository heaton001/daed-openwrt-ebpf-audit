
$src = Join-Path $PSScriptRoot 'daed-linux-arm64\daed-linux-arm64\daed'
$b = [IO.File]::ReadAllBytes($src)
if ($b.Length -ne 50962680) { throw "Unexpected size $($b.Length)" }
$utf8 = [Text.Encoding]::UTF8
$needle = $utf8.GetBytes('/usr/bin/daed-guard')
$hits = @()
for ($i=0;$i -le $b.Length-$needle.Length;$i++) { if($b[$i] -eq 47 -and $b[$i+1] -eq 15) { $same=$true; for($j=0;$j -lt $needle.Length;$j++){if($b[$i+$j] -ne $needle[$j]){$same=$false;break}}; if($same){$hits += $i} } }
Write-Output "guard paths $($hits -join ' ')"
$nd = $utf8.GetBytes('/usr/bin/dae-control')
if ($nd.Length -ne $needle.Length) { throw 'Expected same-length replacement' }
Write-Output "replace len $($needle.Length) count $($hits.Count)"
if ($hits.Count -ne 1) { throw 'Expected one exact path' }
[Array]::Copy($nd,0,$b,$hits[0],$nd.Length)
[IO.File]::WriteAllBytes((Join-Path $PSScriptRoot 'daed-control'),$b)
Write-Output ('control sha256 ' + (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'daed-control') -Algorithm SHA256).Hash.ToLower())