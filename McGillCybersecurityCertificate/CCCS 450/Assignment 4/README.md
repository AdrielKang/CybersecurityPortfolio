VM: Shared group Windows Server 2025 VM hosted on AWS.  
To run the VM from a Windows machine, open the RDP file. Other wise, press "Win + R" and type "mstsc".  
On the computer name field, write the IP or the publuc DNS hostname. Then type the username and the password in the dedicated fields.

# Part 1
## Control 1
### Step 1
Create a folder for the lab: along with relevent subdirectories to collect evidence and for testing.
```
New-Item -ItemType Directory -Path "$env:USERPROFILE\A4_Lab"
New-Item -ItemType Directory -Path "$Lab\Evidence" -Force
```

### Step 2 - Create a non administrative user
Create a folder (protected Windows Directory) for the lab along with relevent subdirectories to collect evidence and for testing.
```
$Password = Read-Host "Enter a password for JaneDoe" -AsSecureString
# type in the password
New-LocalUser -Name "JaneDoe" `
  -Password $Password `
  -FullName "Jane Doe"

# assign to Users group
Add-LocalGroupMember -Group "Users" -Member "JaneDoe"

# Verify she's a regular user and NOT an admin
Get-LocalGroupMember -Group "Users"
Get-LocalGroupMember -Group "Administrators"

# Create a file to see if JaneDoe can read files in the protected Windows directory:
New-Item -Path "C:\Users\a_adriel\A4_Lab\test.txt" -ItemType File
Set-Content -Path "C:\Users\a_adriel\A4_Lab\test.txt" -Value "JaneDoe can Read this file"
```

### Step 3 - Run commands as JaneDoe
```
runas /user:AWSWIN2025\JaneDoe powershell.exe
# Run the following to make sure it's JaneDoe in the terminal that will pop up
whoami
whoami /groups


# Show that JaneDoe can't read protected files:
Get-Content "C:\Users\a_adriel\A4_Lab\test.txt"

# Show that JaneDoe can't create files:
Test-Path "C:\Windows\A4_AdminTest.txt"     #shows that file doesn't exist before creating it
New-Item -Path "C:\Windows\A4_AdminTest.txt" -ItemType File
```

### Step 4 - Give Reading permission to JaneDoe
```
# On an admin terminal, run:
icacls "C:\Users\a_adriel\A4_Lab\test.txt" /grant "AWSWIN2025\JaneDoe:R"

# As JaneDoe, run:
Get-Content "C:\Users\a_adriel\A4_Lab\test.txt"
```

### Step 5 - Remove Reading permission to JaneDoe
```
# On an admin terminal, run:
icacls "C:\Users\a_adriel\A4_Lab\test.txt" /remove:g "AWSWIN2025\JaneDoe"

# As JaneDoe, run:
Get-Content "C:\Users\a_adriel\A4_Lab\test.txt"

```


## Control 2
### Step 1 
Create folder for control 2 and a test file as an administrator
```
New-Item -Path "C:\A4_Control2" -ItemType Directory
New-Item -Path "C:\A4_Control2\dummy.txt" -ItemType File
# Write in the file and check the output
Set-Content -Path "C:\A4_Control2\dummy.txt" -Value "You can read this file"
Get-Content "C:\A4_Control2\dummy.txt"
```
### step 2 - Configure Directory Permission
```
# Show that JaneDoe can read the file
Get-Content "C:\A4_Control2\dummy.txt"

# Remove her permissions (/T applies the rule to every subdirectory/file inside A4_Control2):
icacls "C:\A4_Control2" /remove:g "AWSWIN2025\JaneDoe"
icacls "C:\A4_Control2" /inheritance:r /T

# Make sure JaneDoe can't read files:
Get-Content "C:\A4_Control2\dummy.txt"
```

Part 2
New-LocalUser -Name "A4TestUser" -Password $Password -FullName "Assignment 4 Test Account"
assign to RDP group
Add-LocalGroupMember -Group "Remote Desktop Users"
ran the following commands
Get-LocalUser -Name "A4TestUser" Get-LocalGroupMember -Group "Remote Desktop Users"
enable authentication auditing in powershell run the following command
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
verify the configuration
auditpol /get /subcategory:"Logon"
Part 3
with the exported event viewer saved to a folder execute the script called
Detect-FailedLogins.ps1

