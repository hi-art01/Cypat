$ErrorActionPreference = 'Stop'

# Exercise only the preview, even if a future edit removes its exit.
function Get-CimInstance {
    param($ClassName)
    if ($ClassName -eq 'Win32_Service') { [pscustomobject]@{ StartName = '.\service_test' } }
}
function Get-LocalUser {
    'alice','bob','service_test','login_test','unlisted_test' | ForEach-Object { [pscustomobject]@{ Name = $_ } }
}
function Get-ItemProperty {
    if ($args[0] -like '*\Winlogon') { [pscustomobject]@{ AutoAdminLogon = 1; DefaultUserName = 'login_test' } }
}
function Get-SmbShare {}
function Get-Service {}
function Get-LocalGroupMember {}
function Get-WindowsFeature {}
function Start-Process { throw 'Unexpected relaunch' }
function Read-Host { throw 'Unexpected prompt' }
function New-Item { throw 'Unexpected file creation' }
function Set-Content { throw 'Unexpected write' }
function Add-Content { throw 'Unexpected append' }
function Out-File { throw 'Unexpected log write' }

foreach ($file in Get-ChildItem "$PSScriptRoot\..\scripts\*.ps1") {
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
    if ($errors) { throw ($errors -join ' ') }
    $gate = $ast.EndBlock.Statements | Where-Object { $_.Extent.Text -like 'if ($SelfTest) {*' } | Select-Object -First 1
    if (-not $gate -or $gate.Extent.Text -notmatch 'exit 0') { throw "Missing self-test exit in $file" }
    $body = $ast.Extent.Text.Substring(0, $gate.Extent.StartOffset) + $gate.Extent.Text.Replace('exit 0', 'return')
    $preview = [scriptblock]::Create($body + [Environment]::NewLine + "throw 'Self-test fell through'")
    $result = (& $preview -SelfTest -Force -Users alice -Admins bob -Keep SSH 6>&1 | Out-String)
    if ($result -notmatch 'Self-test complete') { throw "Incomplete preview for $file" }
    $removal = ($result -split '\r?\n' | Where-Object { $_ -match 'unlisted_test' }) -join ' '
    if (-not $removal -or $removal -match 'service_test|login_test') { throw "Incorrect removal list for $file -> $removal" }
    foreach ($badName in 'alice bob','a*') {
        try {
            & $preview -SelfTest -Users $badName 6>$null
            throw "Accepted ambiguous input $badName"
        } catch {
            if ($_.Exception.Message -notmatch 'Invalid account name|contains spaces') { throw }
        }
    }
    if ($ast.ParamBlock.Parameters.Name.VariablePath.UserPath -contains 'KeepPasswords') {
        try {
            & $preview -SelfTest -KeepPasswords -ResetPasswordUsers alice 6>$null
            throw 'Accepted conflicting password options'
        } catch {
            if ($_.Exception.Message -notmatch 'KeepPasswords conflicts') { throw }
        }
    }
    Write-Host "PASS $($file.Name)"
}
