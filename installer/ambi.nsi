Unicode true
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "1.0.17"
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
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchAmbiUnelevated
!define MUI_FINISHPAGE_RUN_TEXT "Запустить Ambi"

; Validate $INSTDIR against unsafe roots, system directories, UNC paths, and symlinks/junctions.
; Returns "OK" on stack if safe, otherwise an error message.
Function ValidateInstDir
  Exch $R0 ; candidate path
  Push $R1
  Push $R2
  StrLen $R1 $R0
  ${If} $R1 < 6
    StrCpy $R0 "Путь установки слишком короткий или указывает на корень диска."
    Goto vid_done
  ${EndIf}
  StrCpy $R1 $R0 2
  ${If} $R1 == "\\"
    StrCpy $R0 "Сетевые (UNC) пути установки не поддерживаются."
    Goto vid_done
  ${EndIf}
  StrCpy $R1 $R0 1 1
  ${If} $R1 != ":"
    StrCpy $R0 "Укажите абсолютный локальный путь установки."
    Goto vid_done
  ${EndIf}
  ; Trim trailing backslash for exact directory comparison
  StrCpy $R1 $R0 1 -1
  ${If} $R1 == "\"
    StrCpy $R0 $R0 -1
  ${EndIf}
  ${If} $R0 == "$PROGRAMFILES64"
  ${OrIf} $R0 == "$PROGRAMFILES"
  ${OrIf} $R0 == "$WINDIR"
  ${OrIf} $R0 == "$SYSDIR"
  ${OrIf} $R0 == "$TEMP"
  ${OrIf} $R0 == "$DESKTOP"
  ${OrIf} $R0 == "$PROFILE"
  ${OrIf} $R0 == "$LOCALAPPDATA"
  ${OrIf} $R0 == "$APPDATA"
    StrCpy $R0 "Нельзя устанавливать Ambi прямо в системную или общую папку. Выберите подпапку, например $PROGRAMFILES64\Ambi."
    Goto vid_done
  ${EndIf}
  ; Reject existing reparse points (symlink / junction)
  System::Call 'kernel32::GetFileAttributesW(w "$R0") i .r2'
  ${If} $2 != -1
    IntOp $R1 $2 & 0x0400
    ${If} $R1 != 0
      StrCpy $R0 "Папка установки не должна быть символической ссылкой или junction."
      Goto vid_done
    ${EndIf}
  ${EndIf}
  ; Require dedicated folder ending in \Ambi (or named Ambi) so icacls /T cannot lock unrelated folders
  StrCpy $R1 $R0 "" -5
  ${If} $R1 != "\Ambi"
    StrCpy $R0 "Для безопасности AmbiService папка установки должна заканчиваться на \Ambi (например, $PROGRAMFILES64\Ambi)."
    Goto vid_done
  ${EndIf}
  StrCpy $R0 "OK"
  vid_done:
  Pop $R2
  Pop $R1
  Exch $R0
FunctionEnd

Function .onInit
  SetShellVarContext all
  SetRegView 64
FunctionEnd

Function .onVerifyInstDir
  Push $INSTDIR
  Call ValidateInstDir
  Pop $0
  ${If} $0 != "OK"
    Abort
  ${EndIf}
FunctionEnd

Function LaunchAmbiUnelevated
  IfFileExists "$INSTDIR\Ambi.exe" 0 +2
    Exec '"$WINDIR\explorer.exe" "$INSTDIR\Ambi.exe"'
FunctionEnd

Function un.onInit
  SetShellVarContext all
  SetRegView 64
  StrLen $0 $INSTDIR
  ${If} $0 < 6
    MessageBox MB_OK|MB_ICONSTOP "Некорректный каталог удаления: $INSTDIR" /SD IDOK
    Abort
  ${EndIf}
  StrCpy $0 $INSTDIR "" -5
  ${If} $0 != "\Ambi"
    MessageBox MB_OK|MB_ICONSTOP "Отказ удаления: путь $INSTDIR не оканчивается на \Ambi." /SD IDOK
    Abort
  ${EndIf}
FunctionEnd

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
  SetShellVarContext all

  ; Re-validate $INSTDIR for silent /S /D=... installations
  Push $INSTDIR
  Call ValidateInstDir
  Pop $0
  ${If} $0 != "OK"
    MessageBox MB_OK|MB_ICONSTOP "$0" /SD IDOK
    Abort "$0"
  ${EndIf}

  ; Stop running AmbiService, and any Ambi.exe / standalone runners/cores strictly inside $INSTDIR
  IfFileExists "$INSTDIR\rf-vpn-runner.exe" 0 +3
    nsExec::ExecToLog '"$INSTDIR\rf-vpn-runner.exe" stop'
    Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop AmbiService'
  Pop $0
  System::Call 'kernel32::SetEnvironmentVariableW(w "AMBI_INSTDIR", w "$INSTDIR")'
  nsExec::ExecToLog `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$d=[IO.Path]::GetFullPath($$env:AMBI_INSTDIR).TrimEnd([char]92)+[char]92; Get-CimInstance Win32_Process | Where-Object { $$_.Name -ieq 'Ambi.exe' -and $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$d,[StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"`
  Pop $0
  System::Call 'kernel32::SetEnvironmentVariableW(w "AMBI_INSTDIR", p 0)'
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
  ; Kill lingering standalone rf-vpn-runner / sing-box / xray strictly launched from $INSTDIR
  System::Call 'kernel32::SetEnvironmentVariableW(w "AMBI_INSTDIR", w "$INSTDIR")'
  nsExec::ExecToLog `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$d=[IO.Path]::GetFullPath($$env:AMBI_INSTDIR).TrimEnd([char]92)+[char]92; Get-CimInstance Win32_Process | Where-Object { ($$_.Name -in 'rf-vpn-runner.exe','sing-box.exe','xray.exe') -and $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$d,[StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"`
  Pop $0
  System::Call 'kernel32::SetEnvironmentVariableW(w "AMBI_INSTDIR", p 0)'

  ; If upgrading over an existing directory (including one with broken/empty file DACLs),
  ; restore clean root ACLs + child inheritance BEFORE copying files so overwrites succeed.
  ${If} ${FileExists} "$INSTDIR\*.*"
    nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*S-1-5-32-545:(OI)(CI)RX"'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR\*" /reset /T /C'
    Pop $0
  ${EndIf}

  SetOutPath "$INSTDIR"
  File /r "${STAGING_DIR}\*.*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Lock down $INSTDIR ACLs cleanly so non-admin users cannot hijack SYSTEM service binaries/DLLs
  ; while every file still inherits valid ACEs (NEVER combine /T with (OI)(CI) on files: Windows
  ; icacls strips inheritance via /inheritance:r and silently drops (OI)(CI) grants on files,
  ; leaving files with empty DACLs!).
  ; SIDs: S-1-5-18 (SYSTEM), S-1-5-32-544 (Administrators), S-1-5-32-545 (Users)
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*S-1-5-32-545:(OI)(CI)RX"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Не удалось применить защищённые права доступа на $INSTDIR (icacls код $0)." /SD IDOK
    Abort "icacls root failed: $0"
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR\*" /reset /T /C'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Не удалось применить наследование прав доступа в $INSTDIR (icacls /reset код $0)." /SD IDOK
    Abort "icacls reset failed: $0"
  ${EndIf}

  ; Pre-create and lock %ProgramData%\Ambi service-runtime tree before starting AmbiService
  CreateDirectory "$APPDATA\Ambi"
  CreateDirectory "$APPDATA\Ambi\service-runtime"
  CreateDirectory "$APPDATA\Ambi\service-runtime\configs"
  CreateDirectory "$APPDATA\Ambi\service-runtime\state"
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$APPDATA\Ambi" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*S-1-5-32-545:(RX)"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Не удалось защитить $APPDATA\Ambi (icacls код $0)." /SD IDOK
    Abort "icacls ProgramData\Ambi failed: $0"
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$APPDATA\Ambi\service-runtime" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*S-1-5-32-545:(RX)"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Не удалось защитить service-runtime (icacls код $0)." /SD IDOK
    Abort "icacls service-runtime failed: $0"
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$APPDATA\Ambi\service-runtime\configs" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Не удалось защитить service-runtime\configs (icacls код $0)." /SD IDOK
    Abort "icacls configs failed: $0"
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$APPDATA\Ambi\service-runtime\state" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*S-1-5-32-545:(RX)"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONSTOP "Не удалось защитить service-runtime\state (icacls код $0)." /SD IDOK
    Abort "icacls state failed: $0"
  ${EndIf}

  ; Install or update Windows Service AmbiService (runs rf-vpn-runner.exe service under LocalSystem)
  nsExec::ExecToLog '"$SYSDIR\sc.exe" query AmbiService'
  Pop $0
  ${If} $0 == 0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" config AmbiService binPath= "\"$INSTDIR\rf-vpn-runner.exe\" service" start= auto DisplayName= "Ambi VPN Service"'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "Не удалось обновить службу AmbiService (sc.exe код $0)." /SD IDOK
      Abort "sc config failed: $0"
    ${EndIf}
  ${Else}
    nsExec::ExecToLog '"$SYSDIR\sc.exe" create AmbiService binPath= "\"$INSTDIR\rf-vpn-runner.exe\" service" start= auto DisplayName= "Ambi VPN Service"'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "Не удалось создать службу AmbiService (sc.exe код $0)." /SD IDOK
      Abort "sc create failed: $0"
    ${EndIf}
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" description AmbiService "Ambi VPN TUN Service (runs sing-box and xray without UAC)"'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Предупреждение: sc description завершился с кодом $0"
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure AmbiService reset= 86400 actions= restart/3000/restart/5000/""/0'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Предупреждение: sc failure завершился с кодом $0"
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start AmbiService'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Предупреждение: sc start AmbiService завершился с кодом $0"
    MessageBox MB_OK|MB_ICONEXCLAMATION "Ambi установлен, но служба AmbiService не запустилась (код $0). Режим TUN может запросить UAC при запуске." /SD IDOK
  ${EndIf}

  ; Start Menu shortcut (app launch only)
  RMDir /r "$SMPROGRAMS\Ambi"
  CreateShortcut "$SMPROGRAMS\Ambi.lnk" "$INSTDIR\Ambi.exe" "" "$INSTDIR\Ambi.exe" 0

  ; Registry metadata (Uninstall.exe was written before ACL reset so it inherits identical ACLs)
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
  SetShellVarContext all

  ; Stop running client cleanly before removing AmbiService
  IfFileExists "$INSTDIR\rf-vpn-runner.exe" 0 +3
    nsExec::ExecToLog '"$INSTDIR\rf-vpn-runner.exe" stop'
    Pop $0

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

  ; Stop Ambi.exe and any stray cores strictly launched from $INSTDIR (never kills portable copies)
  System::Call 'kernel32::SetEnvironmentVariableW(w "AMBI_INSTDIR", w "$INSTDIR")'
  nsExec::ExecToLog `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$d=[IO.Path]::GetFullPath($$env:AMBI_INSTDIR).TrimEnd([char]92)+[char]92; Get-CimInstance Win32_Process | Where-Object { ($$_.Name -in 'Ambi.exe','rf-vpn-runner.exe','sing-box.exe','xray.exe') -and $$_.ExecutablePath -and $$_.ExecutablePath.StartsWith($$d,[StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"`
  Pop $0
  System::Call 'kernel32::SetEnvironmentVariableW(w "AMBI_INSTDIR", p 0)'
  Sleep 400

  ; Restore/clear ONLY Ambi's system proxy using reset-network.ps1 (leaves third-party proxies intact)
  ; and remove stale coexistence.json in user profile
  SetShellVarContext current
  Delete "$LOCALAPPDATA\Ambi\coexistence.json"
  IfFileExists "$INSTDIR\reset-network.ps1" 0 +3
    nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\reset-network.ps1" -UserRuntimeDir "$LOCALAPPDATA\Ambi\runtime"'
    Pop $0

  ; Clean up service isolated runtime in %ProgramData%\Ambi\service-runtime
  SetShellVarContext all
  RMDir /r "$APPDATA\Ambi\service-runtime"
  RMDir "$APPDATA\Ambi"

  ; Remove Windows Run autostart entry
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Ambi"

  ; Remove URI protocol registrations (keep incy:// if reassigned to another client)
  ReadRegStr $1 HKLM "Software\Classes\incy\shell\open\command" ""
  ${If} $1 == '"$INSTDIR\Ambi.exe" "%1"'
    DeleteRegKey HKLM "Software\Classes\incy"
  ${EndIf}
  ReadRegStr $1 HKLM "Software\Classes\ambi\shell\open\command" ""
  ${If} $1 == '"$INSTDIR\Ambi.exe" "%1"'
    DeleteRegKey HKLM "Software\Classes\ambi"
  ${EndIf}

  ; Remove all-users shortcuts
  Delete "$DESKTOP\Ambi.lnk"
  Delete "$SMPROGRAMS\Ambi.lnk"
  RMDir /r "$SMPROGRAMS\Ambi"

  ; Restore clean inheritance on $INSTDIR children first in case an earlier install left broken DACLs
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*S-1-5-32-545:(OI)(CI)RX"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\icacls.exe" "$INSTDIR\*" /reset /T /C'
  Pop $0

  ; Remove known installed files explicitly instead of blind RMDir /r "$INSTDIR"
  Delete "$INSTDIR\Ambi.exe"
  Delete "$INSTDIR\rf-vpn-runner.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.txt"
  Delete "$INSTDIR\reset-network.ps1"
  Delete "$INSTDIR\Reset-Network.cmd"
  Delete "$INSTDIR\portable.flag"
  Delete "$INSTDIR\Uninstall.exe"

  Delete "$INSTDIR\bin\sing-box.exe"
  Delete "$INSTDIR\bin\xray.exe"
  Delete "$INSTDIR\bin\wintun.dll"
  RMDir "$INSTDIR\bin"

  Delete "$INSTDIR\rules\geoip-ru.srs"
  Delete "$INSTDIR\rules\geosite-category-ru.srs"
  Delete "$INSTDIR\rules\geosite-category-gov-ru.srs"
  Delete "$INSTDIR\rules\geosite-category-bank-ru.srs"
  Delete "$INSTDIR\rules\geosite-category-ecommerce-ru.srs"
  Delete "$INSTDIR\rules\geosite-category-education-ru.srs"
  Delete "$INSTDIR\rules\geosite-category-media-ru.srs"
  Delete "$INSTDIR\rules\user-direct.json"
  Delete "$INSTDIR\rules\user-eu.json"
  Delete "$INSTDIR\rules\user-us.json"
  Delete "$INSTDIR\rules\user-block.json"
  RMDir "$INSTDIR\rules"

  IfFileExists "$INSTDIR\ui\index.html" 0 +2
    RMDir /r "$INSTDIR\ui"

  RMDir "$INSTDIR"

  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Ambi"
  DeleteRegKey HKLM "Software\Ambi"

  SetShellVarContext current
  IfSilent skip_user_data_prompt
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Удалить настройки и подписки пользователя в $LOCALAPPDATA\Ambi?$\r$\n$\r$\nНажмите «Нет», чтобы сохранить данные." IDNO skip_user_data_prompt
  RMDir /r "$LOCALAPPDATA\Ambi"
  skip_user_data_prompt:
SectionEnd
