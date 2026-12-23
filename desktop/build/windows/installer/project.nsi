Unicode true

####
## Custom NSIS installer for VPN Hub.
##
## Wails generates ../wails_tools.nsh before invoking makensis, and uses this
## file in preference to its built-in template. Keep !include "wails_tools.nsh"
## so that the WebView2 bootstrapper, binary payload and uninstaller remain
## compatible with `wails build --nsis`.
####

!define INFO_PROJECTNAME    "VPNHub"
!define INFO_COMPANYNAME    "zhaojiale"
!define INFO_PRODUCTNAME    "VPN Hub"
!define INFO_PRODUCTVERSION "0.3.0"
!define INFO_COPYRIGHT      "Copyright © 2026 zhaojiale"
!define PRODUCT_EXECUTABLE  "VPNHub.exe"
!define SHORTCUT_NAME       "多VPN聚合助手"
!define REQUEST_EXECUTION_LEVEL "user"

!include "wails_tools.nsh"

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

!define MUI_ICON "..\icon.ico"
!define MUI_UNICON "..\icon.ico"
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
RequestExecutionLevel user

Function .onInit
  !insertmacro wails.checkArchitecture

  # Warn when another program (typically Clash / Mihomo) has already taken over
  # the system PAC. VPN Hub can coexist with it if the user configures that
  # proxy as the upstream proxy, but the user needs to know before installing.
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "AutoConfigURL"
  StrCmp $0 "" clash_done
  StrCmp $0 "http://127.0.0.1:18091/routes.pac?v=1" clash_done
  Push $0
  Call IsOwnPac
  Pop $1
  StrCmp $1 "1" clash_done
  MessageBox MB_OK|MB_ICONINFORMATION "检测到系统代理已被其他程序接管（$0）。$\r$\n$\r$\n安装后可在 VPN Hub「设置 → 上游代理」中填写对方端口，实现 Clash 共存；或先关闭对方的系统代理开关。"
  clash_done:
FunctionEnd

# IsOwnPac: input is a PAC URL on the stack, output is "1" when it points to
# 127.0.0.1 (the local PAC server of VPN Hub or another local tool).
Function IsOwnPac
  Exch $0
  StrCmp $0 "" not_own
  StrCpy $1 $0 18
  StrCmp $1 "http://127.0.0.1:" is_own
  not_own:
  StrCpy $0 "0"
  Goto done
  is_own:
  StrCpy $0 "1"
  done:
  Exch $0
FunctionEnd

Section
  !insertmacro wails.setShellContext
  !insertmacro wails.webview2runtime

  SetOutPath $INSTDIR
  !insertmacro wails.files

  IfFileExists "$INSTDIR\resources\bin\linkhive.exe" kernel_ok 0
    MessageBox MB_ICONSTOP|MB_OK "安装不完整：缺少 VPN 内核 resources\bin\linkhive.exe，请重新安装。"
    Abort
  kernel_ok:

  CreateShortcut "$SMPROGRAMS\${SHORTCUT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"
  CreateShortcut "$DESKTOP\${SHORTCUT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"

  WriteRegStr HKCU "Software\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}" "InstallDir" "$INSTDIR"
  !insertmacro wails.writeUninstaller
SectionEnd

Section "uninstall"
  !insertmacro wails.setShellContext

  # Only remove the WebView2 user data folder if it belongs to this app.
  RMDir /r "$AppData\${PRODUCT_EXECUTABLE}"
  RMDir /r $INSTDIR

  Delete "$SMPROGRAMS\${SHORTCUT_NAME}.lnk"
  Delete "$DESKTOP\${SHORTCUT_NAME}.lnk"
  DeleteRegKey HKCU "Software\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}"

  !insertmacro wails.deleteUninstaller
SectionEnd
