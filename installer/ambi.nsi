Unicode true
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "1.0.14"
!endif
!ifndef STAGING_DIR
  !define STAGING_DIR "..\dist-release\staging-common"
!endif
!ifndef OUT_FILE
  !define OUT_FILE "..\dist-release\Ambi-${VERSION}-win64-setup.exe"
!endif
!ifndef ICON_FILE
  !define ICON_FILE "..\assets\icon.ico"
!endif

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

; Helper: StrContains (Needle on top, Haystack below -> returns Needle if found, "" otherwise)
Function StrContains
  Exch $R1 ; needle
  Exch
  Exch $R2 ; haystack
  Push $R3
  Push $R4
  Push $R5
  StrLen $R3 $R1
  StrCpy $R4 0
  loop_sc:
    StrCpy $R5 $R2 $R3 $R4
    StrCmp $R5 $R1 found_sc
    StrCmp $R5 "" notfound_sc
    IntOp $R4 $R4 + 1
    Goto loop_sc
  found_sc:
    StrCpy $R1 $R1
    Goto done_sc
  notfound_sc:
    StrCpy $R1 ""
  done_sc:
    Pop $R5
    Pop $R4
    Pop $R3
    Pop $R2
    Exch $R1
FunctionEnd

Function un.StrContains
  Exch $R1
  Exch
  Exch $R2
  Push $R3
  Push $R4
  Push $R5
  StrLen $R3 $R1
  StrCpy $R4 0
  un_loop_sc:
    StrCpy $R5 $R2 $R3 $R4
    StrCmp $R5 $R1 un_found_sc
    StrCmp $R5 "" un_notfound_sc
    IntOp $R4 $R4 + 1
    Goto un_loop_sc
  un_found_sc:
    StrCpy $R1 $R1
    Goto un_done_sc
  un_notfound_sc:
    StrCpy $R1 ""
  un_done_sc:
    Pop $R5
    Pop $R4
    Pop $R3
    Pop $R2
    Exch $R1
FunctionEnd

Name "Ambi ${VERSION}"
OutFile "${OUT_FILE}"
InstallDir "$PROGRAMFILES64\Ambi"
InstallDirRegKey HKLM "Software\Ambi" "InstallDir"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Ambi"
VIAddVersionKey "CompanyName" "Ambi"
VIAddVersionKey "FileDescription" "Ambi — нативный клиент маршрутизации трафика"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Ambi"

!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\Ambi.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Запустить Ambi"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "Russian"
!insertmacro MUI_LANGUAGE "English"

Section "Ambi и служба AmbiService" SecCore
  SectionIn RO
  SetRegView 64

  ; Stop running AmbiService and Ambi.exe cleanly before replacing files
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop AmbiService'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM Ambi.exe /F'
  Pop $0
  ; Wait up to 10s for AmbiService to reach STOPPED state instead of blind Sleep
  StrCpy $R0 0
  wait_stop_install:
    nsExec::ExecToStack '"$SYSDIR\sc.exe" query AmbiService'
    Pop $0
    Pop $1
    ${If} $0 != 0
      Goto wait_stop_install_done
    ${EndIf}
    Push $1
    Push "STOPPED"
    Call StrContains
    Pop $2
    ${If} $2 != ""
      Goto wait_stop_install_done
    ${EndIf}
    IntOp $R0 $R0 + 1
    ${If} $R0 >= 25
      Goto wait_stop_install_done
    ${EndIf}
    Sleep 400
    Goto wait_stop_install
  wait_stop_install_done:

  SetOutPath "$INSTDIR"
  File /r "${STAGING_DIR}\*.*"

  ; Lock down $INSTDIR ACLs so non-admin users cannot hijack SYSTEM service binaries/DLLs
  ; SIDs: S-1-5-18 (SYSTEM), S-1-5-32-544 (Administrators), S-1-5-32-545 (Users)
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*S-1-5-32-545:(OI)(CI)RX"'
  Pop $0

  ; Install or update Windows Service AmbiService (runs rf-vpn-runner.exe service under LocalSystem)
  nsExec::ExecToLog '"$SYSDIR\sc.exe" query AmbiService'
  Pop $0
  ${If} $0 == 0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" config AmbiService binPath= "\"$INSTDIR\rf-vpn-runner.exe\" service" start= auto DisplayName= "Ambi VPN Service"'
    Pop $0
  ${Else}
    nsExec::ExecToLog '"$SYSDIR\sc.exe" create AmbiService binPath= "\"$INSTDIR\rf-vpn-runner.exe\" service" start= auto DisplayName= "Ambi VPN Service"'
    Pop $0
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" description AmbiService "Ambi VPN TUN Service (runs sing-box and xray without UAC)"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure AmbiService reset= 86400 actions= restart/3000/restart/5000/""/0'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start AmbiService'
  Pop $0

  ; Start Menu shortcut (app launch only)
  RMDir /r "$SMPROGRAMS\Ambi"
  CreateShortcut "$SMPROGRAMS\Ambi.lnk" "$INSTDIR\Ambi.exe" "" "$INSTDIR\Ambi.exe" 0

  ; Registry metadata and Uninstaller
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Ambi" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\Ambi" "Version" "${VERSION}"

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi" "DisplayName" "Ambi"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi" "Publisher" "Ambi"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi" "DisplayIcon" "$INSTDIR\Ambi.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi" "NoRepair" 1
SectionEnd

Section "Ярлык на рабочем столе" SecDesktop
  CreateShortcut "$DESKTOP\Ambi.lnk" "$INSTDIR\Ambi.exe" "" "$INSTDIR\Ambi.exe" 0
SectionEnd

Section "Ассоциации ссылок incy:// и ambi://" SecProtocols
  SetRegView 64
  WriteRegStr HKLM "Software\Classes\incy" "" "URL:INCY Subscription Link"
  WriteRegStr HKLM "Software\Classes\incy" "URL Protocol" ""
  WriteRegStr HKLM "Software\Classes\incy\DefaultIcon" "" "$INSTDIR\Ambi.exe,0"
  WriteRegStr HKLM "Software\Classes\incy\shell\open\command" "" '"$INSTDIR\Ambi.exe" "%1"'

  WriteRegStr HKLM "Software\Classes\ambi" "" "URL:Ambi Subscription Link"
  WriteRegStr HKLM "Software\Classes\ambi" "URL Protocol" ""
  WriteRegStr HKLM "Software\Classes\ambi\DefaultIcon" "" "$INSTDIR\Ambi.exe,0"
  WriteRegStr HKLM "Software\Classes\ambi\shell\open\command" "" '"$INSTDIR\Ambi.exe" "%1"'
SectionEnd

LangString DESC_SecCore ${LANG_RUSSIAN} "Клиент Ambi, ядра sing-box/Xray и служба AmbiService для запуска TUN без UAC."
LangString DESC_SecDesktop ${LANG_RUSSIAN} "Создать ярлык Ambi на рабочем столе."
LangString DESC_SecProtocols ${LANG_RUSSIAN} "Открывать ссылки incy:// и ambi:// из браузера сразу в Ambi."

LangString DESC_SecCore ${LANG_ENGLISH} "Ambi client, sing-box/Xray cores, and AmbiService for UAC-free TUN."
LangString DESC_SecDesktop ${LANG_ENGLISH} "Create a Desktop shortcut for Ambi."
LangString DESC_SecProtocols ${LANG_ENGLISH} "Open incy:// and ambi:// subscription links directly in Ambi."

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} $(DESC_SecCore)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} $(DESC_SecDesktop)
  !insertmacro MUI_DESCRIPTION_TEXT ${SecProtocols} $(DESC_SecProtocols)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetRegView 64

  ; Stop and delete AmbiService (poll until STOPPED up to 10s)
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop AmbiService'
  Pop $0
  StrCpy $R0 0
  wait_stop_uninst:
    nsExec::ExecToStack '"$SYSDIR\sc.exe" query AmbiService'
    Pop $0
    Pop $1
    ${If} $0 != 0
      Goto wait_stop_uninst_done
    ${EndIf}
    Push $1
    Push "STOPPED"
    Call un.StrContains
    Pop $2
    ${If} $2 != ""
      Goto wait_stop_uninst_done
    ${EndIf}
    IntOp $R0 $R0 + 1
    ${If} $R0 >= 25
      Goto wait_stop_uninst_done
    ${EndIf}
    Sleep 400
    Goto wait_stop_uninst
  wait_stop_uninst_done:
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete AmbiService'
  Pop $0

  ; Stop Ambi.exe if running
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM Ambi.exe /F'
  Pop $0
  Sleep 400

  ; Clean up service isolated runtime in %ProgramData%\Ambi\service-runtime
  SetShellVarContext all
  RMDir /r "$APPDATA\Ambi\service-runtime"
  SetShellVarContext current

  ; Force-clear current user's WinINET system proxy and refresh WinINET
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyEnable" 0
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyServer"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Internet Settings" "ProxyOverride"
  System::Call 'wininet::InternetSetOptionW(p 0, i 39, p 0, i 0)'
  System::Call 'wininet::InternetSetOptionW(p 0, i 37, p 0, i 0)'

  ; Remove Windows Run autostart entry
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Ambi"

  ; Remove URI protocol registrations (keep incy:// if reassigned to another client)
  ReadRegStr $1 HKLM "Software\Classes\incy\shell\open\command" ""
  ${If} $1 == '"$INSTDIR\Ambi.exe" "%1"'
    DeleteRegKey HKLM "Software\Classes\incy"
  ${EndIf}
  DeleteRegKey HKLM "Software\Classes\ambi"

  ; Remove shortcuts and install directory
  Delete "$DESKTOP\Ambi.lnk"
  Delete "$SMPROGRAMS\Ambi.lnk"
  RMDir /r "$SMPROGRAMS\Ambi"
  RMDir /r "$INSTDIR"

  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi"
  DeleteRegKey HKLM "Software\Ambi"

  IfSilent skip_user_data_prompt
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Удалить настройки и подписки пользователя в $LOCALAPPDATA\Ambi?$\r$\n$\r$\nНажмите «Нет», чтобы сохранить данные." IDNO skip_user_data_prompt
  RMDir /r "$LOCALAPPDATA\Ambi"
  skip_user_data_prompt:
SectionEnd
