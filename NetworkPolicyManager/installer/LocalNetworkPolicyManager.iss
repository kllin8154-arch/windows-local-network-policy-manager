#ifndef AppVersion
  #error AppVersion must be provided by package-installer.ps1.
#endif
#define AppDisplayName "本地网络策略管理器"
#define LauncherName "本地网络策略管理器.exe"
#define ManagerName "本地网络策略管理器.ps1"

[Setup]
AppId={{C97220C5-129F-400F-BCDD-A81DCC77EDDA}
AppName={#AppDisplayName}
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}
VersionInfoDescription={#AppDisplayName}安装程序
AppPublisher=kllin8154-arch
AppPublisherURL=https://github.com/kllin8154-arch/windows-local-network-policy-manager
DefaultDirName={autopf}\LocalNetworkPolicyManager
DefaultGroupName={#AppDisplayName}
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#LauncherName}
SetupIconFile=..\assets\app.ico
OutputBaseFilename=LocalNetworkPolicyManager-Setup-{#AppVersion}-win-x64
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
#ifdef ChineseMessages
Name: "chinesesimplified"; MessagesFile: "{#ChineseMessages}"
#endif

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "..\..\{#LauncherName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\{#ManagerName}"; DestDir: "{app}\NetworkPolicyManager"; Flags: ignoreversion
Source: "..\Update.ps1"; DestDir: "{app}\NetworkPolicyManager"; Flags: ignoreversion
Source: "..\version.txt"; DestDir: "{app}\NetworkPolicyManager"; Flags: ignoreversion
Source: "..\network-rules.default.json"; DestDir: "{app}\NetworkPolicyManager"; Flags: ignoreversion
Source: "installed.mode"; DestDir: "{app}\NetworkPolicyManager"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppDisplayName}"; Filename: "{app}\{#LauncherName}"; WorkingDir: "{app}"
Name: "{autodesktop}\{#AppDisplayName}"; Filename: "{app}\{#LauncherName}"; WorkingDir: "{app}"; Tasks: desktopicon
