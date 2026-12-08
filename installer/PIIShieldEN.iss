#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#define AppName "PII Shield EN"
#define AppExe "PIIShieldEN.exe"

[Setup]
AppId={{D8B0D742-52FF-434E-A239-40590BE84A90}
AppMutex=PIIShieldENDesktopAppMutex
AppName={#AppName}
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}
VersionInfoDescription={#AppName} - local PII de-identification setup
DefaultDirName={localappdata}\Programs\PIIShieldEN
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
OutputDir=..\dist
OutputBaseFilename=PIIShieldEN-Setup-{#AppVersion}-x64
SetupIconFile=..\assets\app.ico
UninstallDisplayIcon={app}\{#AppExe}
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
CloseApplications=yes
CloseApplicationsFilter=PIIShieldEN.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\dist\PIIShieldEN\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: checkedonce

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; Flags: postinstall nowait skipifsilent
Filename: "{app}\{#AppExe}"; Flags: nowait; Check: IsPIIShieldUpdate

[Code]
function IsPIIShieldUpdate: Boolean;
begin
  Result := ExpandConstant('{param:PIISHIELDUPDATE|0}') = '1';
end;
