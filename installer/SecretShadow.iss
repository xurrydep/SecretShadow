; SecretShadow Inno Setup script (unsigned)
; Requires Inno Setup 6+. Build on a machine with ISCC.exe:
;   ISCC.exe installer\SecretShadow.iss

#define AppName "SecretShadow"
#define AppVersion "0.1.0"
#define AppPublisher "SecretShadow"
#define AppExeName "SecretShadow.exe"

[Setup]
AppId={{7D8D5F7A-1D2B-4B7D-A9A2-SECRETshadow}}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
OutputDir=..\artifacts\installer
OutputBaseFilename=SecretShadow-Setup-win-x64
Compression=lzma
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\artifacts\package\desktop\*"; DestDir: "{app}\desktop"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\artifacts\package\engine\secretshadow-engine.exe"; DestDir: "{app}\engine"; Flags: ignoreversion
Source: "..\artifacts\package\scripts\*"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\artifacts\package\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\artifacts\package\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\desktop\{#AppExeName}"
Name: "{group}\SecretShadow Kaldir"; Filename: "{uninstallexe}"

[Run]
Filename: "powershell.exe"; Parameters: "-ExecutionPolicy Bypass -File ""{app}\scripts\install-service.ps1"" -BinaryPath ""{app}\engine\secretshadow-engine.exe"" -DataDir ""{commonappdata}\SecretShadow"""; Flags: runhidden; StatusMsg: "SecretShadow servisi kuruluyor..."

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-ExecutionPolicy Bypass -File ""{app}\scripts\uninstall-service.ps1"""; Flags: runhidden; RunOnceId: "SecretShadowServiceRemove"
