# Draws src/installer/app.ico: the 4-tile Local Co-op mark (same colours as docs/assets/banner.svg), PNG frames 256/48/32/16.
# Run: powershell -NoProfile -File tools/make_app_icon.ps1
Add-Type -AssemblyName System.Drawing
$out = Join-Path $PSScriptRoot '..\src\installer\app.ico'
$colors = '#E0393E', '#F2A33A', '#3BB89A', '#4C8DF0'

function Round-Rect($g, $brush, [float]$x, [float]$y, [float]$w, [float]$r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $r
    $p.AddArc($x, $y, $d, $d, 180, 90); $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $w - $d, $d, $d, 0, 90); $p.AddArc($x, $y + $w - $d, $d, $d, 90, 90); $p.CloseFigure()
    $g.FillPath($brush, $p); $p.Dispose()
}

function Draw-Mark([int]$s) {
    $b = New-Object System.Drawing.Bitmap $s, $s, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($b)
    $g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'AntiAliasGridFit'
    $gap = [Math]::Max(1, [Math]::Round($s * 0.06)); $t = ($s - $gap) / 2; $r = [Math]::Max(1, $t * 0.2)
    for ($i = 0; $i -lt 4; $i++) {
        $br = New-Object System.Drawing.SolidBrush ([System.Drawing.ColorTranslator]::FromHtml($colors[$i]))
        Round-Rect $g $br (($i % 2) * ($t + $gap)) ([Math]::Floor($i / 2) * ($t + $gap)) $t $r; $br.Dispose()
    }
    if ($s -ge 32) {   # "4" on the red tile; too small to read below 32 px
        $f = New-Object System.Drawing.Font 'Segoe UI', ([float]($t * 0.72)), ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
        $sf = New-Object System.Drawing.StringFormat; $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
        $g.DrawString('4', $f, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF 0, ([float]($t * 0.04)), $t, $t), $sf)
    }
    $g.Dispose(); $b
}

$sizes = 256, 48, 32, 16
$pngs = foreach ($s in $sizes) { $bm = Draw-Mark $s; $ms = New-Object System.IO.MemoryStream; $bm.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); , $ms.ToArray() }
$w = New-Object System.IO.BinaryWriter ([System.IO.File]::Create($out))
$w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]$sizes.Count)
$off = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $w.Write([byte]($sizes[$i] -band 0xff)); $w.Write([byte]($sizes[$i] -band 0xff)); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([int16]1); $w.Write([int16]32); $w.Write([int]$pngs[$i].Length); $w.Write([int]$off); $off += $pngs[$i].Length
}
foreach ($p in $pngs) { $w.Write($p) }
$w.Close(); "wrote $out"
