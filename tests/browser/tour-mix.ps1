param(
  [string]$Voice = "artifacts/tour/voice.wav",
  [string]$FFmpeg = "ffmpeg"
)
$ErrorActionPreference = "Stop"
$bed = "artifacts/tour/bed.mp4"
$mix = "artifacts/ZeroTrace-tour.wav"
$filter = "[0:a]volume=-6dB[m];[1:a]highpass=f=75,loudnorm=I=-16:TP=-2:LRA=8,aresample=48000,apad,atrim=duration=42[v];[m][v]amix=inputs=2:duration=first:dropout_transition=0,volume=2,alimiter=limit=0.91:level=false,atrim=duration=42[a]"
& $FFmpeg -v error -y -i $bed -i $Voice -filter_complex $filter -map "[a]" -ar 48000 -ac 1 $mix
if ($LASTEXITCODE) { throw "Tour mix failed" }
& $FFmpeg -v error -y -i $bed -i $mix -map 0:v -map 1:a -c:v copy -c:a aac -b:a 160k -movflags +faststart -t 42 artifacts/tour/narrated.mp4
if ($LASTEXITCODE) { throw "Video export failed" }
Copy-Item artifacts/tour/narrated.mp4 apps/web/public/zerotrace-tour.mp4 -Force
