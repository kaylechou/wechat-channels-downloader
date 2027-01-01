; 微信视频号下载助手 (WCD) NSIS installer — per-user, no admin.
; ENCODING: this file MUST stay UTF-8 with BOM and be compiled with
; /INPUTCHARSET UTF8 (build-windows.ps1 does). Without both, makensis
; on a non-Chinese Windows reads the Chinese literals as ANSI and the
; installer shows mojibake (0.1.0 bug, user screenshot 2027-01-01).
;
; Canonical staging layout (produced by build-windows.ps1, checked by
; tools/verify_staging.py). File names must match exactly:
;   WeChatChannelsDownloader.exe  Qt UI (app/CMakeLists.txt OUTPUT_NAME)
;   wcd.exe                       Go core
;   Qt6*.dll, platforms\, styles\, imageformats\, translations\,
;   VC runtime DLLs               windeployqt --compiler-runtime output
;   ffmpeg\ffmpeg.exe, ffmpeg\ffprobe.exe, ffmpeg\LICENSE
;   rules\channels-rules.json
;   components-provenance.json
;   aria2\aria2c.exe              optional, included if present in staging
;
; Build:  makensis /DSTAGE=<staging dir> /DVERSION=<x.y.z> wcd.nsi
; Install dir: %LOCALAPPDATA%\Programs\WCD (per-user; system proxy and
; trust store changes the app makes are per-user too, so admin is never
; needed and Program Files is never touched).

Unicode True
!include "MUI2.nsh"
!include "LogicLib.nsh"

!ifndef STAGE
  !error "STAGE not defined: makensis /DSTAGE=<staging dir> /DVERSION=<x.y.z> wcd.nsi"
!endif
!ifndef VERSION
  !error "VERSION not defined: makensis /DSTAGE=<staging dir> /DVERSION=<x.y.z> wcd.nsi (no silent stale default)"
!endif
!ifndef VERSION_NUMERIC
  !error "VERSION_NUMERIC not defined: numeric x.y.z for VIProductVersion (build-windows.ps1 derives it)"
!endif
!ifndef OUTFILE
  !define OUTFILE "WCD-Setup-${VERSION}.exe"
!endif

Name "微信视频号下载助手"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\WeChatChannelsDownloader"
InstallDirRegKey HKCU "Software\WCD" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
VIProductVersion "${VERSION_NUMERIC}.0"
VIAddVersionKey "ProductName" "微信视频号下载助手"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "JK SPACE"

!define MUI_ABORTWARNING
; Installer/uninstaller icon = app icon shipped in staging.
!define MUI_ICON "${STAGE}\icon.ico"
!define MUI_UNICON "${STAGE}\icon.ico"
; Install-path page: default is per-user (no admin); user may browse
; to any folder. InstallDirRegKey remembers the chosen path on upgrade.
!define MUI_DIRECTORYPAGE_TEXT_TOP "选择「微信视频号下载助手」的安装文件夹。默认装到当前用户目录（不需要管理员权限）；点「浏览…」可改到其它路径（例如 D:\\Apps\\WeChatChannelsDownloader）。升级安装会记住上次选择的路径。"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\WeChatChannelsDownloader.exe"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
  ; Refuse to overwrite a running instance (locked exe = half-updated app).
  nsExec::ExecToStack 'cmd /c tasklist /FI "IMAGENAME eq WeChatChannelsDownloader.exe" | find /I "WeChatChannelsDownloader.exe"'
  Pop $0
  ${If} $0 == 0
    MessageBox MB_OK|MB_ICONEXCLAMATION /SD IDOK "微信视频号下载助手正在运行，请先退出再安装/升级。"
    Abort
  ${EndIf}
FunctionEnd

Section "Install"
  SetOutPath "$INSTDIR"
  ; Whole staging tree: UI + core + Qt DLL deployment + ffmpeg + rules.
  ; verify_staging.py has already asserted the required files exist.
  File /r "${STAGE}\*.*"

  CreateShortcut "$DESKTOP\微信视频号下载助手.lnk" "$INSTDIR\WeChatChannelsDownloader.exe" "" "$INSTDIR\icon.ico"
  CreateDirectory "$SMPROGRAMS\微信视频号下载助手"
  CreateShortcut "$SMPROGRAMS\微信视频号下载助手\微信视频号下载助手.lnk" "$INSTDIR\WeChatChannelsDownloader.exe" "" "$INSTDIR\icon.ico"
  CreateShortcut "$SMPROGRAMS\微信视频号下载助手\卸载.lnk" "$INSTDIR\Uninstall.exe"

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\WCD" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD" "DisplayName" "微信视频号下载助手"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD" "Publisher" "JK SPACE"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD" "NoRepair" 1
SectionEnd

Section "Uninstall"
  ; 1) Restore network + trust BEFORE deleting files, via the core's
  ;    cleanup hook: restore the backed-up system proxy (only if this app
  ;    set it), remove the local CA from the user trust store, restore
  ;    engineConfig if compatibility mode is on. The hook is idempotent.
  ;    Contract: `wcd.exe cleanup --uninstall` exits 0 only when every
  ;    restore step succeeded or was not needed.
  ClearErrors
  ExecWait '"$INSTDIR\wcd.exe" cleanup --uninstall' $0
  ${If} ${Errors}
    StrCpy $0 "无法运行 wcd.exe"
  ${EndIf}
  ${If} $0 != 0
    ; Fallback: `ca uninstall` revokes the system trust entry by the
    ; on-disk ca.crt fingerprint and only then deletes the CA files
    ; (plain file deletion would leave the root trusted). Its exit code
    ; is checked and reported, never swallowed.
    ClearErrors
    ExecWait '"$INSTDIR\wcd.exe" ca uninstall' $1
    ${If} ${Errors}
      StrCpy $1 "无法运行 wcd.exe"
    ${EndIf}
    ${If} $1 == 0
      MessageBox MB_OK|MB_ICONEXCLAMATION /SD IDOK "自动还原未完全成功（cleanup 退出码 $0），但证书信任已撤销。$\n请检查：Windows 设置 → 网络和 Internet → 代理，确认代理已关闭或恢复为你原来的设置。"
    ${Else}
      MessageBox MB_OK|MB_ICONEXCLAMATION /SD IDOK "自动还原未完全成功（cleanup 退出码 $0，ca uninstall 退出码 $1）。$\n请检查：Windows 设置 → 网络和 Internet → 代理，确认代理已关闭或恢复为你原来的设置；$\n并在证书管理器（当前用户 → 受信任的根证书颁发机构）中删除 WCD Local CA（如仍存在）。"
    ${EndIf}
  ${EndIf}

  ; 2) Shortcuts + registry (per-user only).
  Delete "$DESKTOP\微信视频号下载助手.lnk"
  Delete "$DESKTOP\微信视频号下载器.lnk"
  RMDir /r "$SMPROGRAMS\微信视频号下载器"
  RMDir /r "$SMPROGRAMS\微信视频号下载助手"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\WCD"
  DeleteRegKey HKCU "Software\WCD"

  ; 3) Program files. User data (~\.wcd: CA, settings, diag) and downloads
  ;    are kept unless the user explicitly chooses to delete data.
  RMDir /r "$INSTDIR"
  MessageBox MB_YESNO|MB_ICONQUESTION /SD IDNO "是否同时删除本机数据（$PROFILE\.wcd，含本地证书与设置）？$\n已下载的视频不在此目录，不受影响。" IDNO keepData
    RMDir /r "$PROFILE\.wcd"
  keepData:
SectionEnd
