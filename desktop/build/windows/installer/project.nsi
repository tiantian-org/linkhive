Unicode true

####
## Custom NSIS installer for VPN Hub (user scope, bundles the LinkHive kernel).
##
## Wails generates ../wails_tools.nsh before invoking makensis, and uses this
## file in preference to its built-in template. Keep !include "wails_tools.nsh"
## so that the WebView2 bootstrapper, binary payload and uninstaller remain
## compatible with `wails build -nsis -installscope user`.
## Manual makensis (without -D flags) defaults to user scope below.
####

!define INFO_PROJECTNAME    "VPNHub"
!define INFO_COMPANYNAME    "zhaojiale"
!define INFO_PRODUCTNAME    "VPN Hub"
!define INFO_COPYRIGHT      "Copyright © 2026 zhaojiale"
!define PRODUCT_EXECUTABLE  "VPNHub.exe"
!define SHORTCUT_NAME       "多VPN聚合助手"

!ifndef REQUEST_EXECUTION_LEVEL
  !define REQUEST_EXECUTION_LEVEL "user"
!endif
!ifndef WAILS_INSTALL_SCOPE
  !define WAILS_INSTALL_SCOPE "user"
!endif

!include "wails_tools.nsh"
; Note: INFO_PRODUCTVERSION and RequestExecutionLevel come from wails_tools.nsh
; (fed from wails.json info.productVersion) and are intentionally not redefined here.

VIProductVersion "${INFO_PRODUCTVERSION}.0"
VIFileVersion    "${INFO_PRODUCTVERSION}.0"
VIAddVersionKey "CompanyName"     "${INFO_COMPANYNAME}"
VIAddVersionKey "FileDescription" "${INFO_PRODUCTNAME} Installer"
VIAddVersionKey "ProductVersion"  "${INFO_PRODUCTVERSION}"
VIAddVersionKey "FileVersion"     "${INFO_PRODUCTVERSION}"
VIAddVersionKey "LegalCopyright"  "${INFO_COPYRIGHT}"
VIAddVersionKey "ProductName"     "${INFO_PRODUCTNAME}"

ManifestDPIAware true

!include "MUI.nsh"

!define MUI_ICON "${__FILEDIR__}\..\icon.ico"
!define MUI_UNICON "${__FILEDIR__}\..\icon.ico"
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${PRODUCT_EXECUTABLE}"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Name "${INFO_PRODUCTNAME}"
OutFile "..\..\bin\VPNHub-Setup-${INFO_PRODUCTVERSION}.exe"
InstallDir "$LOCALAPPDATA\Programs\${INFO_PRODUCTNAME}"
InstallDirRegKey HKCU "Software\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}" "InstallDir"
ShowInstDetails show

Function .onInit
  !insertmacro wails.checkArchitecture

  # Warn when another program (typically Clash / Mihomo) has already taken over
  # the system PAC. VPN Hub can coexist with it if the user configures that
  # proxy as the upstream proxy, but the user needs to know before installing.
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "AutoConfigURL"
  StrCmp $0 "" clash_done
  Push $0
  Call IsOwnPac
  Pop $1
  StrCmp $1 "1" clash_done
  MessageBox MB_OK|MB_ICONINFORMATION "检测到系统代理已被其他程序接管（$0）。$\r$\n$\r$\n安装后可在 VPN Hub「设置 → 上游代理」中填写对方端口，实现 Clash 共存；或先关闭对方的系统代理开关。"
  clash_done:
FunctionEnd

# IsOwnPac: input is a PAC URL on the stack, output is "1" when it points to
# 127.0.0.1 (the local PAC server of VPN Hub or another local tool).
# Preserves caller's $0 and $1.
Function IsOwnPac
  Exch $0
  Push $1
  StrCmp $0 "" not_own
  StrCpy $1 $0 17
  StrCmp $1 "http://127.0.0.1:" is_own
  not_own:
  StrCpy $0 "0"
  Goto done
  is_own:
  StrCpy $0 "1"
  done:
  Pop $1
  Exch $0
FunctionEnd

Section
  !insertmacro wails.setShellContext

  # Upgrade over legacy Electron 0.2.x installed in the same $LOCALAPPDATA\Programs\VPN Hub:
  # - run its own silent uninstaller ("Uninstall VPN Hub.exe") in place (_?= avoids temp-copy hang)
  # - remove stale "VPN Hub.exe" and its electron-builder uninstall key only if the old
  #   uninstaller is gone afterwards (so a failed uninstall does not silently drop registration)
  IfFileExists "$INSTDIR\Uninstall VPN Hub.exe" 0 legacy_uninstaller_done
    DetailPrint "Removing legacy Electron 0.2.x installation..."
    ExecWait '"$INSTDIR\Uninstall VPN Hub.exe" /currentuser /S _?=$INSTDIR' $0
  legacy_uninstaller_done:
  IfFileExists "$INSTDIR\Uninstall VPN Hub.exe" legacy_cleanup_done 0
    Delete "$INSTDIR\VPN Hub.exe"
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\69125e49-13e4-506b-a704-1893761f7265"
  legacy_cleanup_done:
  # Legacy Electron autostart value name ("cn.zhaojiale.vpnhub") points to old VPN Hub.exe.
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "cn.zhaojiale.vpnhub"

  !insertmacro wails.webview2runtime

  SetOutPath $INSTDIR
  !insertmacro wails.files

  # Bundle the LinkHive kernel next to VPNHub.exe at resources\bin\linkhive.exe.
  # `File` resolves at makensis compile time, so a missing kernel fails the build immediately.
  SetOutPath "$INSTDIR\resources\bin"
  File "${__FILEDIR__}\..\..\..\resources\bin\linkhive.exe"
  SetOutPath "$INSTDIR"

  IfFileExists "$INSTDIR\resources\bin\linkhive.exe" kernel_ok 0
    MessageBox MB_ICONSTOP|MB_OK "安装不完整：缺少 VPN 内核 resources\bin\linkhive.exe，请重新安装。"
    Abort
  kernel_ok:

  CreateShortcut "$SMPROGRAMS\${SHORTCUT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}" "" "$INSTDIR\${PRODUCT_EXECUTABLE}" 0
  CreateShortcut "$DESKTOP\${SHORTCUT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}" "" "$INSTDIR\${PRODUCT_EXECUTABLE}" 0

  WriteRegStr HKCU "Software\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}" "InstallDir" "$INSTDIR"
  !insertmacro wails.writeUninstaller
SectionEnd

Section "uninstall"
  !insertmacro wails.setShellContext

  # Clear our local PAC URL before stopping the app so browsers do not point at a dead
  # 127.0.0.1 PAC after uninstall. Limitation: WinINET/browser PAC caches in already-running
  # browser processes may take a moment or require a browser reload to refresh.
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "AutoConfigURL"
  StrCmp $0 "" pac_done
  StrCpy $1 $0 17
  StrCmp $1 "http://127.0.0.1:" 0 pac_done
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "AutoConfigURL"
    DetailPrint "Cleared local system PAC (AutoConfigURL) to avoid broken proxy after uninstall."
  pac_done:

  # Ask VPN Hub to close gracefully first (CloseMainWindow); closeToTray may intercept that,
  # so follow with a force-stop scoped to executables under THIS $INSTDIR only.
  DetailPrint "Stopping VPN Hub and bundled kernel..."
  nsExec::ExecToLog `powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "$exe = '$INSTDIR\${PRODUCT_EXECUTABLE}'; Get-Process -Name VPNHub -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } | ForEach-Object { $_.CloseMainWindow() | Out-Null }"`
  Sleep 1500
  nsExec::ExecToLog `powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command "$paths = @('$INSTDIR\${PRODUCT_EXECUTABLE}', '$INSTDIR\resources\bin\linkhive.exe'); Get-Process -Name VPNHub,linkhive -ErrorAction SilentlyContinue | Where-Object { $paths -contains $_.Path } | Stop-Process -Force -ErrorAction SilentlyContinue"`

  # Only remove WebView2 user data folder and explicitly installed files.
  RMDir /r "$AppData\${PRODUCT_EXECUTABLE}"
  Delete "$INSTDIR\${PRODUCT_EXECUTABLE}"
  Delete "$INSTDIR\resources\bin\linkhive.exe"
  RMDir "$INSTDIR\resources\bin"
  RMDir "$INSTDIR\resources"

  Delete "$SMPROGRAMS\${SHORTCUT_NAME}.lnk"
  Delete "$DESKTOP\${SHORTCUT_NAME}.lnk"
  # New app's loginItemName in lifecycle.go is "VPN Hub".
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "VPN Hub"
  DeleteRegKey HKCU "Software\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}"

  !insertmacro wails.deleteUninstaller

  # Non-recursive: preserve user-created files in custom install directories.
  RMDir "$INSTDIR"
SectionEnd
