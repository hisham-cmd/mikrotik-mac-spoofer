# نظام التحكم في MikroTik MAC Spoofer المتقدم

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("start", "stop", "status", "scan", "hijack", "restore", "stats", "clean", "help")]
    [string]$Action = "help",
    
    [Parameter(Mandatory=$false)]
    [string]$TargetIp,
    
    [Parameter(Mandatory=$false)]
    [string]$TargetMac,
    
    [Parameter(Mandatory=$false)]
    [string]$SubnetMask,
    
    [Parameter(Mandatory=$false)]
    [switch]$Force = $false
)

$ServerUrl = "http://localhost:3003"
$ApiKey = "kgs_9f2c8e4b7a1d5f3c6b0e8a2d4c7f9b1e"

function Show-Banner {
    Write-Host "`n"
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host "    MikroTik MAC Spoofer - نظام انتحال الهوية الكامل" -ForegroundColor Yellow
    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host "`n"
}

function Invoke-Api {
    param(
        [string]$Method = "GET",
        [string]$Endpoint,
        [object]$Body = $null
    )
    
    $headers = @{
        "Authorization" = "Bearer $ApiKey"
        "Content-Type" = "application/json"
    }
    
    $uri = "$ServerUrl$Endpoint"
    
    try {
        if ($Method -eq "GET") {
            $response = Invoke-RestMethod -Uri $uri -Method $Method -Headers $headers -ErrorAction Stop
        } else {
            $jsonBody = if ($Body) { $Body | ConvertTo-Json } else { "{}" }
            $response = Invoke-RestMethod -Uri $uri -Method $Method -Headers $headers -Body $jsonBody -ErrorAction Stop
        }
        
        return $response
    } catch {
        Write-Host "خطأ في الاتصال بالخادم: $_" -ForegroundColor Red
        return $null
    }
}

function Start-Server {
    Write-Host "بدء تشغيل الخادم..." -ForegroundColor Green
    
    $nodeProcess = Get-Process node -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "*mikrotik*" }
    
    if ($nodeProcess) {
        Write-Host "الخادم يعمل بالفعل (PID: $($nodeProcess.Id))" -ForegroundColor Yellow
        return
    }
    
    Start-Process -FilePath "node" -ArgumentList "src/index.js" -WorkingDirectory $PWD -WindowStyle Minimized
    Write-Host "تم بدء تشغيل الخادم" -ForegroundColor Green
    
    # انتظار بدء الخادم
    Start-Sleep -Seconds 5
    Test-Server
}

function Stop-Server {
    Write-Host "إيقاف الخادم..." -ForegroundColor Yellow
    
    $nodeProcess = Get-Process node -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "*mikrotik*" }
    
    if ($nodeProcess) {
        $nodeProcess | Stop-Process -Force
        Write-Host "تم إيقاف الخادم" -ForegroundColor Green
    } else {
        Write-Host "الخادم غير قيد التشغيل" -ForegroundColor Yellow
    }
}

function Test-Server {
    Write-Host "التحقق من حالة الخادم..." -ForegroundColor Cyan
    
    try {
        $status = Invoke-Api -Endpoint "/api/status"
        
        if ($status) {
            Write-Host "✅ الخادم يعمل" -ForegroundColor Green
            Write-Host "   العنوان: $ServerUrl" -ForegroundColor Cyan
            Write-Host "   الحالة: $($status.value.cardRotator.rotationState)" -ForegroundColor Cyan
            
            if ($status.value.session) {
                Write-Host "   الجلسة النشطة: $($status.value.session.username)" -ForegroundColor Cyan
            }
            
            return $true
        }
    } catch {
        Write-Host "❌ الخادم غير متاح" -ForegroundColor Red
        return $false
    }
}

function Get-NetworkDevices {
    Write-Host "مسح الأجهزة النشطة على الشبكة..." -ForegroundColor Cyan
    
    try {
        $result = Invoke-Api -Endpoint "/api/network/probe-real"
        
        if ($result -and $result.isSuccess -and $result.value.hosts) {
            Write-Host "`n📊 نتائج المسح:" -ForegroundColor Green
            Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
            
            $devices = $result.value.hosts | Sort-Object { $_.isFavorite } -Descending
            
            foreach ($device in $devices | Select-Object -First 20) {
                $icon = if ($device.isFavorite) { "⭐" } else { "📱" }
                $confirmed = if ($device.isConfirmed) { "✅" } else { "⚠️" }
                
                Write-Host "$icon $confirmed $($device.ip.PadRight(15)) $($device.mac.PadRight(17)) $($device.vendor)" -ForegroundColor $(if ($device.isFavorite) { "Yellow" } else { "White" })
            }
            
            Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
            Write-Host "إجمالي الأجهزة: $($result.value.totalFound)" -ForegroundColor Cyan
            Write-Host "المؤكدة: $($result.value.confirmedCount)" -ForegroundColor Green
            
            return $devices
        } else {
            Write-Host "فشل المسح" -ForegroundColor Red
            return $null
        }
    } catch {
        Write-Host "خطأ في المسح: $_" -ForegroundColor Red
        return $null
    }
}

function Invoke-IdentityHijack {
    param(
        [string]$Ip,
        [string]$Mac,
        [string]$Mask
    )
    
    if (-not $Ip -or -not $Mac) {
        Write-Host "يجب تحديد IP و MAC للهدف" -ForegroundColor Red
        return
    }
    
    Write-Host "`n🔍 التحقق من إمكانية انتحال الجهاز..." -ForegroundColor Cyan
    
    # التحقق أولاً
    $validation = Invoke-Api -Method "POST" -Endpoint "/api/hijack/validate" -Body @{
        targetIp = $Ip
        targetMac = $Mac
    }
    
    if (-not $validation -or -not $validation.valid) {
        Write-Host "❌ لا يمكن انتحال هذا الجهاز:" -ForegroundColor Red
        Write-Host "   $($validation.error)" -ForegroundColor Red
        return
    }
    
    Write-Host "✅ الجهاز مناسب للانتحال" -ForegroundColor Green
    
    if (-not $Force) {
        $confirmation = Read-Host "هل تريد المتابعة؟ (y/N)"
        if ($confirmation -ne "y") {
            Write-Host "تم إلغاء العملية" -ForegroundColor Yellow
            return
        }
    }
    
    Write-Host "`n🎯 بدء انتحال الهوية الكاملة..." -ForegroundColor Cyan
    
    $hijackBody = @{
        targetIp = $Ip
        targetMac = $Mac
        dnsServers = @("8.8.8.8", "8.8.4.4")
    }
    
    if ($Mask) {
        $hijackBody.subnetMask = $Mask
    }
    
    $result = Invoke-Api -Method "POST" -Endpoint "/api/hijack/full-identity" -Body $hijackBody
    
    if ($result -and $result.isSuccess) {
        Write-Host "`n✅ تم انتحال الهوية بنجاح!" -ForegroundColor Green
        Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
        Write-Host "الهدف: $($result.value.target.ip) ($($result.value.target.mac))" -ForegroundColor White
        Write-Host "MAC الجديد: $($result.value.target.hijackedMac)" -ForegroundColor White
        Write-Host "الشبكة: $($result.value.network.gateway)/$($result.value.network.subnetMask)" -ForegroundColor White
        Write-Host "اختبار الاتصال: $($result.value.connectionTest.gateway)" -ForegroundColor $(if ($result.value.connectionTest.gateway) { "Green" } else { "Red" })
        Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
        
        # عرض الهجمات النشطة
        Get-ActiveHijacks
    } else {
        Write-Host "❌ فشل انتحال الهوية" -ForegroundColor Red
        if ($result) {
            Write-Host "   $($result.error)" -ForegroundColor Red
        }
    }
}

function Restore-Identity {
    Write-Host "استعادة الهوية الأصلية..." -ForegroundColor Cyan
    
    $result = Invoke-Api -Method "POST" -Endpoint "/api/hijack/restore-identity"
    
    if ($result -and $result.isSuccess) {
        Write-Host "✅ تمت استعادة الهوية الأصلية" -ForegroundColor Green
        Write-Host "   DHCP مفعل: $($result.value.dhcpEnabled)" -ForegroundColor White
        Write-Host "   اختبار الاتصال: $($result.value.connectionTest)" -ForegroundColor $(if ($result.value.connectionTest) { "Green" } else { "Red" })
    } else {
        Write-Host "❌ فشل استعادة الهوية" -ForegroundColor Red
    }
}

function Get-SystemStats {
    Write-Host "`n📈 إحصائيات النظام" -ForegroundColor Cyan
    Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
    
    # حالة الخادم
    $status = Invoke-Api -Endpoint "/api/status"
    if ($status) {
        Write-Host "الخادم: $($ServerUrl)" -ForegroundColor White
        Write-Host "حالة التدوير: $($status.value.cardRotator.rotationState)" -ForegroundColor White
    }
    
    # إحصائيات IP-MAC
    $tracker = Invoke-Api -Endpoint "/api/tracker/ip-mac-pairs"
    if ($tracker -and $tracker.isSuccess) {
        Write-Host "أزواج IP-MAC: $($tracker.value.stats.totalPairs)" -ForegroundColor White
        Write-Host "أجهزة منتحلة: $($tracker.value.stats.hijackedCount)" -ForegroundColor White
    }
    
    # الهجمات النشطة
    $active = Invoke-Api -Endpoint "/api/hijack/active"
    if ($active -and $active.isSuccess) {
        Write-Host "هجمات نشطة: $($active.value.stats.activeHijacks)" -ForegroundColor White
    }
    
    Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
}

function Get-ActiveHijacks {
    Write-Host "`n🎯 الهجمات النشطة" -ForegroundColor Cyan
    Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
    
    $result = Invoke-Api -Endpoint "/api/hijack/active"
    
    if ($result -and $result.isSuccess -and $result.value.active.Count -gt 0) {
        foreach ($hijack in $result.value.active) {
            Write-Host "📍 $($hijack.targetIp) ($($hijack.targetMac))" -ForegroundColor Yellow
            Write-Host "   MAC منتحل: $($hijack.hijackedMac)" -ForegroundColor White
            Write-Host "   الشبكة: $($hijack.gateway)/$($hijack.subnetMask)" -ForegroundColor White
            Write-Host "   الوقت: $(Get-TimeAgo $hijack.timestamp)" -ForegroundColor Gray
            Write-Host "   ──────────────────────────────" -ForegroundColor DarkGray
        }
    } else {
        Write-Host "لا توجد هجمات نشطة" -ForegroundColor Yellow
    }
    
    Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
}

function Clear-SystemData {
    Write-Host "مسح بيانات النظام..." -ForegroundColor Yellow
    
    if (-not $Force) {
        $confirmation = Read-Host "هل تريد مسح جميع البيانات؟ (y/N)"
        if ($confirmation -ne "y") {
            Write-Host "تم إلغاء العملية" -ForegroundColor Yellow
            return
        }
    }
    
    # مسح بيانات التتبع
    $clearResult = Invoke-Api -Method "DELETE" -Endpoint "/api/tracker/clear"
    if ($clearResult -and $clearResult.isSuccess) {
        Write-Host "✅ تم مسح بيانات التتبع" -ForegroundColor Green
    }
    
    # مسح السجلات المحلية
    $dataFiles = Get-ChildItem -Path "data" -Filter "*.json" -ErrorAction SilentlyContinue
    $logFiles = Get-ChildItem -Path "logs" -Filter "*.log" -ErrorAction SilentlyContinue
    
    if ($dataFiles) {
        $dataFiles | Remove-Item -Force
        Write-Host "✅ تم مسح ملفات البيانات" -ForegroundColor Green
    }
    
    if ($logFiles) {
        $logFiles | Remove-Item -Force
        Write-Host "✅ تم مسح ملفات السجلات" -ForegroundColor Green
    }
    
    Write-Host "تم تنظيف النظام" -ForegroundColor Green
}

function Get-TimeAgo {
    param([string]$Timestamp)
    
    if (-not $Timestamp) { return "غير معروف" }
    
    $date = [DateTime]::Parse($Timestamp)
    $span = [DateTime]::Now - $date
    
    if ($span.TotalMinutes -lt 1) {
        return "منذ قليل"
    } elseif ($span.TotalHours -lt 1) {
        return "منذ $([math]::Floor($span.TotalMinutes)) دقيقة"
    } elseif ($span.TotalDays -lt 1) {
        return "منذ $([math]::Floor($span.TotalHours)) ساعة"
    } else {
        return "منذ $([math]::Floor($span.TotalDays)) يوم"
    }
}

function Show-Help {
    Show-Banner
    
    Write-Host "أوامر النظام:" -ForegroundColor Cyan
    Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
    
    Write-Host "  .\control-system.ps1 start" -ForegroundColor Yellow
    Write-Host "    بدء تشغيل الخادم" -ForegroundColor White
    
    Write-Host "  .\control-system.ps1 stop" -ForegroundColor Yellow
    Write-Host "    إيقاف الخادم" -ForegroundColor White
    
    Write-Host "  .\control-system.ps1 status" -ForegroundColor Yellow
    Write-Host "    عرض حالة النظام" -ForegroundColor White
    
    Write-Host "  .\control-system.ps1 scan" -ForegroundColor Yellow
    Write-Host "    مسح الأجهزة النشطة" -ForegroundColor White
    
    Write-Host "  .\control-system.ps1 hijack -TargetIp 192.168.1.100 -TargetMac AA:BB:CC:DD:EE:FF" -ForegroundColor Yellow
    Write-Host "    انتحال هوية جهاز" -ForegroundColor White
    
    Write-Host "  .\control-system.ps1 restore" -ForegroundColor Yellow
    Write-Host "    استعادة الهوية الأصلية" -ForegroundColor White
    
    Write-Host "  .\control-system.ps1 stats" -ForegroundColor Yellow
    Write-Host "    عرض إحصائيات النظام" -ForegroundColor White
    
    Write-Host "  .\control-system.ps1 clean -Force" -ForegroundColor Yellow
    Write-Host "    مسح جميع البيانات (استخدم -Force لتخطي التأكيد)" -ForegroundColor White
    
    Write-Host "════════════════════════════════════════" -ForegroundColor DarkGray
    Write-Host "`nأمثلة:" -ForegroundColor Cyan
    
    Write-Host "  # انتحال جهاز مع تحديد subnet mask" -ForegroundColor Gray
    Write-Host "  .\control-system.ps1 hijack -TargetIp 172.21.34.45 -TargetMac 90:EE:C7:98:BF:3D -SubnetMask 255.255.255.0" -ForegroundColor White
    
    Write-Host "`n  # مسح شامل مع عرض النتائج" -ForegroundColor Gray
    Write-Host "  .\control-system.ps1 scan" -ForegroundColor White
    
    Write-Host "`n  # إعادة ضبط النظام كامل" -ForegroundColor Gray
    Write-Host "  .\control-system.ps1 stop; .\control-system.ps1 clean -Force; .\control-system.ps1 start" -ForegroundColor White
    
    Write-Host "`n════════════════════════════════════════" -ForegroundColor DarkGray
    Write-Host "الموقع: $ServerUrl" -ForegroundColor Cyan
    Write-Host "الدليل الكامل: GUIDE_IDENTITY_HIJACK.md" -ForegroundColor Cyan
}

# التنفيذ الرئيسي
Show-Banner

switch ($Action) {
    "start" {
        Start-Server
    }
    "stop" {
        Stop-Server
    }
    "status" {
        if (Test-Server) {
            Get-SystemStats
            Get-ActiveHijacks
        }
    }
    "scan" {
        if (Test-Server) {
            Get-NetworkDevices
        }
    }
    "hijack" {
        if (Test-Server) {
            Invoke-IdentityHijack -Ip $TargetIp -Mac $TargetMac -Mask $SubnetMask
        }
    }
    "restore" {
        if (Test-Server) {
            Restore-Identity
        }
    }
    "stats" {
        if (Test-Server) {
            Get-SystemStats
        }
    }
    "clean" {
        Clear-SystemData
    }
    "help" {
        Show-Help
    }
    default {
        Show-Help
    }
}

Write-Host "`n"