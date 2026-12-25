# Adds what the harmless cases need to the lab's domain: programs that do suspicious-looking
# work for good reasons, a second domain controller, and six new colleagues. The passwords are
# made up, and only ever worked in that domain.
$ErrorActionPreference = 'Stop'
$root = (Get-ADDomain).DistinguishedName

function Add-Account($name, $login, $password, $ou) {
    New-ADUser -Name $name -SamAccountName $login -UserPrincipalName "$login@corp.internal" -Path "OU=$ou,$root" `
        -PasswordNeverExpires $true -Enabled $true -AccountPassword (ConvertTo-SecureString $password -AsPlainText -Force)
}
foreach ($login in 'svc_scanner', 'svc_monitor', 'svc_report', 'svc_dirsync') { Add-Account $login $login 'Case-7-services-2027' 'Service accounts' }
foreach ($name in 'Aarav Gupta', 'Isha Bose', 'Kabir Anand', 'Maya Thomas', 'Rehan Ali', 'Zoya Fernandes') {
    Add-Account $name $name.ToLower().Replace(' ', '.') 'Welcome-to-Corp-2027' 'People'
}
New-ADComputer -Name DC02 -SamAccountName 'DC02$' -Enabled $true -AccountPassword (ConvertTo-SecureString 'Case-7-services-2027' -AsPlainText -Force)

# These two may copy the directory, like Microsoft Entra Connect and a real domain controller.
foreach ($account in 'svc_dirsync', 'DC02$') {
    foreach ($right in 'Replicating Directory Changes', 'Replicating Directory Changes All') { dsacls.exe $root /G "CORP\${account}:CA;$right" | Out-Null }
}
'prepared'
