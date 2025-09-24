!include "MUI2.nsh"

Name "FreedomVPN"
OutFile "FreedomVPN-Setup.exe"
InstallDir "$PROGRAMFILES\FreedomVPN"
RequestExecutionLevel admin

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "German"

Section "Main" SEC01
  SetOutPath "$INSTDIR"
  File "..\build\FreedomVPN.exe"

  DetailPrint "Installiere Abhängigkeiten (OpenVPN/TAP, lyrebird)…"
  nsExec::ExecToLog '"$INSTDIR\FreedomVPN.exe" --install-deps'
  Pop $0
  StrCmp $0 "error" 0 +2
    MessageBox MB_ICONSTOP "Fehler bei der Installation der Abhängigkeiten."

  CreateShortCut "$SMPROGRAMS\FreedomVPN.lnk" "$INSTDIR\FreedomVPN.exe"
SectionEnd
