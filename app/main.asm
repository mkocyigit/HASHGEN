; HASHGEN-MASM.exe - GUI (pure MASM x64, no CRT)
; Per-Monitor-V2 DPI aware, double buffered, GDI+ anti-aliased shapes, dark Fluent style.
; Features: file / text modes, per-algorithm selection (persisted), category filter chips,
; search + hash verification, variable row heights, multi-threaded file engine.
OPTION CASEMAP:NONE
INCLUDE common.inc

; ---- kernel32 ----
EXTERN GetModuleHandleW:PROC, ExitProcess:PROC, CreateThread:PROC, CloseHandle:PROC
EXTERN WaitForSingleObject:PROC, CreateFileW:PROC, ReadFile:PROC, WriteFile:PROC, GetFileSizeEx:PROC
EXTERN QueryPerformanceCounter:PROC, QueryPerformanceFrequency:PROC
EXTERN MultiByteToWideChar:PROC, WideCharToMultiByte:PROC, GlobalAlloc:PROC, GlobalLock:PROC
EXTERN GlobalUnlock:PROC, GetProcessHeap:PROC, HeapAlloc:PROC, HeapFree:PROC, lstrlenW:PROC
EXTERN lstrcmpA:PROC, lstrcmpiW:PROC, lstrlenA:PROC, lstrcpyW:PROC, lstrcatW:PROC
EXTERN GetEnvironmentVariableW:PROC, CreateDirectoryW:PROC, GetActiveProcessorCount:PROC
; ---- user32 ----
EXTERN RegisterClassExW:PROC, CreateWindowExW:PROC, DefWindowProcW:PROC, GetMessageW:PROC
EXTERN TranslateMessage:PROC, DispatchMessageW:PROC, PostQuitMessage:PROC, LoadCursorW:PROC
EXTERN LoadIconW:PROC, SetCursor:PROC, InvalidateRect:PROC, BeginPaint:PROC, EndPaint:PROC
EXTERN SetWindowPos:PROC, GetDpiForWindow:PROC, SetProcessDpiAwarenessContext:PROC
EXTERN MonitorFromPoint:PROC, GetMonitorInfoW:PROC, GetCursorPos:PROC, TrackMouseEvent:PROC
EXTERN SetTimer:PROC, KillTimer:PROC, GetKeyState:PROC, ShowWindow:PROC, UpdateWindow:PROC
EXTERN MoveWindow:PROC, SendMessageW:PROC, GetWindowTextLengthW:PROC, GetWindowTextW:PROC
EXTERN OpenClipboard:PROC, EmptyClipboard:PROC, SetClipboardData:PROC, CloseClipboard:PROC
EXTERN PostMessageW:PROC, wsprintfA:PROC, DrawTextW:PROC, FillRect:PROC, SetFocus:PROC
EXTERN GetFocus:PROC
; ---- gdi32 ----
EXTERN CreateCompatibleDC:PROC, CreateCompatibleBitmap:PROC, SelectObject:PROC, DeleteObject:PROC
EXTERN BitBlt:PROC, CreateFontW:PROC, SetBkMode:PROC, SetTextColor:PROC, SetBkColor:PROC
EXTERN CreateSolidBrush:PROC, IntersectClipRect:PROC, SelectClipRgn:PROC, GetTextExtentPoint32W:PROC
; ---- misc ----
EXTERN GetDpiForMonitor:PROC, DwmSetWindowAttribute:PROC, SetWindowTheme:PROC
EXTERN DragAcceptFiles:PROC, DragQueryFileW:PROC, DragFinish:PROC, GetOpenFileNameW:PROC
EXTERN GetCommandLineW:PROC, CommandLineToArgvW:PROC
EXTERN RegGetValueW:PROC, SetCapture:PROC, ReleaseCapture:PROC, GdipSetPenDashStyle:PROC
; ---- gdiplus flat API ----
EXTERN GdiplusStartup:PROC, GdipCreateFromHDC:PROC, GdipDeleteGraphics:PROC
EXTERN GdipSetSmoothingMode:PROC, GdipSetPixelOffsetMode:PROC, GdipCreatePath:PROC
EXTERN GdipDeletePath:PROC, GdipAddPathArcI:PROC, GdipClosePathFigure:PROC
EXTERN GdipCreateSolidFill:PROC, GdipDeleteBrush:PROC, GdipFillPath:PROC
EXTERN GdipCreatePen1:PROC, GdipDeletePen:PROC, GdipDrawPath:PROC
EXTERN GdipSetClipRectI:PROC, GdipResetClip:PROC

WM_CREATE        EQU 0001h
WM_DESTROY       EQU 0002h
WM_SIZE          EQU 0005h
WM_PAINT         EQU 000Fh
WM_ERASEBKGND    EQU 0014h
WM_SETCURSOR     EQU 0020h
WM_GETMINMAXINFO EQU 0024h
WM_SETFONT       EQU 0030h
WM_KEYDOWN       EQU 0100h
WM_COMMAND       EQU 0111h
WM_TIMER         EQU 0113h
WM_CTLCOLOREDIT  EQU 0133h
WM_MOUSEMOVE     EQU 0200h
WM_LBUTTONDOWN   EQU 0201h
WM_MOUSEWHEEL    EQU 020Ah
WM_DROPFILES     EQU 0233h
WM_MOUSELEAVE    EQU 02A3h
WM_DPICHANGED    EQU 02E0h
WM_HF_DONE       EQU 8002h

DT_CENTER     EQU 1
DT_RIGHT      EQU 2
DT_VCENTER    EQU 4
DT_BOTTOM     EQU 8
DT_WORDBREAK  EQU 10h
DT_SINGLELINE EQU 20h
DT_NOPREFIX   EQU 800h
DT_EDITCONTROL EQU 2000h
DT_END_ELLIPSIS EQU 8000h


NCHIP EQU 8
NBTN  EQU 5
TIMER_TOAST EQU 1
TIMER_PROG  EQU 2

; hit ids
H_TAB0  EQU 1
H_TAB1  EQU 2
H_DROP  EQU 3
H_CHIP  EQU 10                  ; 10..17
H_BTN   EQU 20                  ; 20..23
H_ROW   EQU 1000                ; 1000 + visible index
H_THEME EQU 30
H_SCROLL EQU 40
WM_LBUTTONUP EQU 0202h
WM_SETTINGCHANGE EQU 001Ah

; ---------------- macros ----------------
SV MACRO dst, dip
    mov  ecx, dip
    call S
    mov  dst, eax
ENDM

SETRC MACRO rr, l, t, r, b
    mov  eax, l
    mov  DWORD PTR rr, eax
    mov  eax, t
    mov  DWORD PTR rr+4, eax
    mov  eax, r
    mov  DWORD PTR rr+8, eax
    mov  eax, b
    mov  DWORD PTR rr+12, eax
ENDM

TXT8 MACRO s, rr, col, fnt, fl
    mov  g_dtf, fl
    lea  rcx, s
    lea  rdx, rr
    mov  r8d, col
    mov  r9, fnt
    call draw_text8
ENDM

TXT8P MACRO preg, rr, col, fnt, fl
    mov  g_dtf, fl
    mov  rcx, preg
    lea  rdx, rr
    mov  r8d, col
    mov  r9, fnt
    call draw_text8
ENDM

TXTW MACRO preg, rr, col, fnt, fl
    mov  g_dtf, fl
    mov  rcx, preg
    lea  rdx, rr
    mov  r8d, col
    mov  r9, fnt
    call draw_textw
ENDM

SHAPE MACRO fn, x, y, w, h, rad, argb
    mov  eax, argb
    mov  g_argb, eax
    mov  eax, rad
    mov  g_rad, eax
    mov  ecx, x
    mov  edx, y
    mov  r8d, w
    mov  r9d, h
    call fn
ENDM

.data
ALIGN 8
g_hInst    QWORD 0
g_hwnd     QWORD 0
g_hEdit    QWORD 0
g_hSearch  QWORD 0
g_memDC    QWORD 0
g_memBmp   QWORD 0
g_gfx      QWORD 0
g_gdipTok  QWORD 0
g_bgBrush  QWORD 0
g_edBrush  QWORD 0
g_hThread  QWORD 0
g_hFile    QWORD 0
g_fileName QWORD 0
g_done     QWORD 0
g_total    QWORD 0
g_qpf      QWORD 1
g_t0       QWORD 0
g_gen      QWORD 0
fTitle     QWORD 0
fSubT      QWORD 0
fBody      QWORD 0
fBold      QWORD 0
fBig       QWORD 0
fMono      QWORD 0
fSmall     QWORD 0
fPill      QWORD 0
fIcon      QWORD 0
fIconBig   QWORD 0
fIconSm    QWORD 0

g_dpi      DWORD 96
g_cw       DWORD 0
g_ch       DWORD 0
g_bmpW     DWORD 0
g_bmpH     DWORD 0
g_rad      DWORD 0
g_argb     DWORD 0
g_dtf      DWORD 0
g_mode     DWORD 0
g_hover    DWORD 0
g_tracking DWORD 0
g_scroll   DWORD 0
g_busy     DWORD 0
g_cancel   DWORD 0
g_hasFile  DWORD 0
g_toastOn  DWORD 0
g_chip     DWORD 0                      ; 0 = selected, 1 = all, 2.. = category
g_visN     DWORD 0
g_contentH DWORD 0
g_monoW    DWORD 8
g_monoH    DWORD 16
g_smode    DWORD 0                      ; search: 0 none, 1 name filter, 2 hex verify
g_matchN   DWORD 0
g_matchIdx DWORD 0
g_nThreads DWORD 1
g_ioErr    DWORD 0
g_themePref DWORD 0                     ; 0 = follow Windows, 1 = light, 2 = dark
g_light    DWORD 0
g_upper    DWORD 0                      ; show hex digests in upper case
g_drag     DWORD 0                      ; dragging the scroll thumb
g_dragOff  DWORD 0
g_dash     DWORD 0                      ; stroke_round draws a dashed outline

; ---- active theme (copied from theme_dark / theme_light; keep the order) ----
ALIGN 4
THEME_CUR LABEL DWORD
C_WHITE      DWORD 0                    ; primary text
C_TEXT       DWORD 0                    ; hash text
C_GREY       DWORD 0
C_DIM        DWORD 0
C_ACCENT     DWORD 0
C_GREEN      DWORD 0
C_RED        DWORD 0
A_ACCENT     DWORD 0                    ; ARGB
T_bg         DWORD 0                    ; COLORREF
T_card       DWORD 0                    ; ARGB from here
T_border     DWORD 0
T_hover      DWORD 0
T_tabSel     DWORD 0
T_cardHover  DWORD 0
T_list       DWORD 0
T_listBorder DWORD 0
T_rowHover   DWORD 0
T_cbOff      DWORD 0
T_scroll     DWORD 0
T_chipSel    DWORD 0
T_check      DWORD 0                    ; COLORREF from here
T_featOff    DWORD 0
T_editText   DWORD 0
T_editBg     DWORD 0
T_caption    DWORD 0
T_capText    DWORD 0
T_dark       DWORD 0
catText      DWORD 6 DUP(0)
catFill      DWORD 6 DUP(0)
THEME_END LABEL DWORD
THEME_N EQU (THEME_END - THEME_CUR) / 4

theme_dark \
    DWORD 0FFFFFFh, 0E8E8E8h, 0A0A0A0h, 06A6A6Ah, 0FFC24Ch, 05FCB6Ch, 06B6BFFh, 0FF4CC2FFh
    DWORD 0202020h
    DWORD 0FF2B2B2Bh, 0FF3A3A3Ah, 0FF353535h, 0FF404040h, 0FF313131h, 0FF272727h, 0FF333333h
    DWORD 0FF323232h, 0FF7A7A7Ah, 050FFFFFFh, 0334CC2FFh
    DWORD 0202020h, 05A5A5Ah, 0F0F0F0h, 02B2B2Bh, 0202020h, 0F0F0F0h, 1
    DWORD 05FCB6Ch, 000B9FFh, 0FFC24Ch, 0FF8CC0h, 07A8CFFh, 0B4C8C8h
    DWORD 336CCB5Fh, 33FFB900h, 334CC2FFh, 33C08CFFh, 33FF8C7Ah, 33C8C8B4h
theme_light \
    DWORD 01A1A1Ah, 0202020h, 05C5C5Ch, 09A9A9Ah, 0B85F00h, 00F7B0Fh, 01C2BC4h, 0FF005FB8h
    DWORD 0F3F3F3h
    DWORD 0FFFFFFFFh, 0FFE0E0E0h, 0FFEFEFEFh, 0FFEAEAEAh, 0FFFAFAFAh, 0FFFCFCFCh, 0FFE5E5E5h
    DWORD 0FFF0F0F0h, 0FF8A8A8Ah, 040000000h, 01F005FB8h
    DWORD 0FFFFFFh, 0B4B4B4h, 01A1A1Ah, 0FFFFFFh, 0F3F3F3h, 01A1A1Ah, 0
    DWORD 00F7B0Fh, 0005D9Dh, 0B85F00h, 0C03F7Ah, 01C2BC4h, 06B6B5Ah
    DWORD 220F7B0Fh, 229D5D00h, 22005FB8h, 227A3FC0h, 22C42B1Ch, 225A6B6Bh

; layout (physical pixels)
L_pad  DWORD 0
L_tabX DWORD 0
L_tabY DWORD 0
L_tabW DWORD 0
L_tabH DWORD 0
L_srchX DWORD 0
L_srchW DWORD 0
L_dropX DWORD 0
L_dropY DWORD 0
L_dropW DWORD 0
L_dropH DWORD 0
L_progY DWORD 0
L_chipY DWORD 0
L_chipH DWORD 0
L_listX DWORD 0
L_listY DWORD 0
L_listW DWORD 0
L_listH DWORD 0
L_footY DWORD 0
L_hashX DWORD 0                         ; offset of hash column inside a row
L_hashW DWORD 0
L_baseH DWORD 0
; scaled constants
kk1 DWORD 0
kk2 DWORD 0
kk3 DWORD 0
kk4 DWORD 0
kk5 DWORD 0
kk6 DWORD 0
kk7 DWORD 0
kk8 DWORD 0
kk9 DWORD 0
kk10 DWORD 0
kk11 DWORD 0
kk12 DWORD 0
kk14 DWORD 0
kk16 DWORD 0
kk18 DWORD 0
kk20 DWORD 0
kk22 DWORD 0
kk24 DWORD 0
kk26 DWORD 0
kk28 DWORD 0
kk32 DWORD 0
kk36 DWORD 0
kk40 DWORD 0
kk44 DWORD 0
kk46 DWORD 0
kk48 DWORD 0
kk62 DWORD 0
kk76 DWORD 0
kk84 DWORD 0
kk86 DWORD 0
kk88 DWORD 0
kk90 DWORD 0
kk140 DWORD 0
kk330 DWORD 0
kk340 DWORD 0
; scratch geometry
tx DWORD 0
ty DWORD 0
tw DWORD 0
th DWORD 0
rx DWORD 0
ry DWORD 0
rw DWORD 0
rh DWORD 0
rc  DWORD 4 DUP(0)
rc2 DWORD 4 DUP(0)
chipX DWORD NCHIP DUP(0)
chipW DWORD NCHIP DUP(0)
btnX  DWORD NBTN DUP(0)

.data?
ALIGN 16
g_path    WORD 1024 DUP(?)
g_tmpPath WORD 1024 DUP(?)
g_info    WORD 256 DUP(?)
g_toast   WORD 256 DUP(?)
g_srchW   WORD 300 DUP(?)
g_cfgPath WORD 600 DUP(?)
wClass    WORD 64 DUP(?)
wTitle    WORD 64 DUP(?)
wEdit     WORD 16 DUP(?)
wTheme    WORD 32 DUP(?)
wThemeL   WORD 32 DUP(?)
wTmp      WORD 300 DUP(?)
srch8     BYTE 600 DUP(?)
tmp8      BYTE 1024 DUP(?)
size8     BYTE 64 DUP(?)
chipLbl   BYTE NCHIP*64 DUP(?)
ALIGN 16
vis       DWORD MAXALGO DUP(?)
rowTop    DWORD MAXALGO+1 DUP(?)
results   BYTE RESSLOT*MAXALGO DUP(?)
ALIGN 16
ctxArea   BYTE CTXSLOT*MAXALGO DUP(?)
outArea   BYTE OUTSLOT*MAXALGO DUP(?)

.const
s_class    BYTE "HashGenMasmWnd",0
s_title    BYTE "HASHGEN-MASM",0
s_editcls  BYTE "EDIT",0
s_theme    BYTE "DarkMode_CFD",0
s_themeL   BYTE "Explorer",0
s_regKey   BYTE "Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",0
s_regVal   BYTE "AppsUseLightTheme",0
s_tipLight BYTE "Aydınlık temaya geç",0
s_tipDark  BYTE "Koyu temaya geç",0
s_thLight  BYTE "#theme=light",13,10,0
s_thDark   BYTE "#theme=dark",13,10,0
w_icoSun   WORD 0E706h,0
w_icoMoon  WORD 0E708h,0
face_disp  BYTE "Segoe UI Variable Display",0
face_text  BYTE "Segoe UI Variable Text",0
face_mono  BYTE "Cascadia Mono",0
face_icon  BYTE "Segoe Fluent Icons",0
s_appdata  BYTE "APPDATA",0
s_cfgdir   BYTE "\HASHGEN-MASM",0
s_cfgfile  BYTE "\settings.txt",0
s_cue      BYTE "Algoritma ara veya hash yapıştırıp doğrula…",0

s_subtitle BYTE "Saf x64 Assembly ile yazılmış yüksek performanslı hash üreteci   ·   %u algoritma",0
s_tabFile  BYTE "Dosya",0
s_tabText  BYTE "Metin",0
s_dropMain BYTE "Dosyayı buraya sürükleyin veya seçmek için tıklayın",0
s_dropHint BYTE "Ctrl+O  ·  Ctrl+F arama  ·  Dosyalar bellek eşlemeli ve tüm çekirdeklerle işlenir",0
s_computing BYTE "Hesaplanıyor…",0
s_off      BYTE "kapalı",0
s_dash     BYTE "—",0
s_progress BYTE "%%%u   ·   %u MB/s   ·   kalan %u sn   ·   %u algoritma, %u iş parçacığı   ·   iptal için tıklayın",0
s_cancelled BYTE "Hesaplama iptal edildi",0
s_empty1   BYTE "Bu görünümde algoritma yok",0
s_empty2   BYTE "Aramayı temizleyin veya “Tümü” çipinden algoritma işaretleyin",0
s_caseLo   BYTE "ab",0
s_caseUp   BYTE "AB",0
s_upperLn  BYTE "#upper",13,10,0
s_ready    BYTE "Hazır   ·   %u / %u algoritma seçili",0
s_copied   BYTE "%s panoya kopyalandı",0
s_copiedAll BYTE "%u sonuç panoya kopyalandı",0
s_openErr  BYTE "Dosya açılamadı",0
s_heavySkip BYTE "Parola/KDF algoritmaları 1 MB üzerindeki dosyalarda kapatıldı",0
s_ioErrMsg BYTE "Okuma hatası",0
s_match    BYTE "✓  Eşleşti: %s",0
s_match2   BYTE "✓  Eşleşti: %s (+%u)",0
s_nomatch  BYTE "✗  Bu hash hiçbir sonuçla eşleşmiyor",0
s_infofmt  BYTE "%s   ·   %u MB/s   ·   %u.%03u sn   ·   %u algoritma",0
s_sizefmt  BYTE "%u.%02u %s",0
s_bytesfmt BYTE "%u bayt",0
s_GB BYTE "GB",0
s_MB BYTE "MB",0
s_KB BYTE "KB",0
s_lineFmt  BYTE "%-28s %s",13,10,0
s_chipFmt  BYTE "%s  %u",0
s_ch0 BYTE "Seçili",0
s_ch1 BYTE "Tümü",0
s_ch2 BYTE "Kripto",0
s_ch3 BYTE "Eski",0
s_ch4 BYTE "Hızlı",0
s_ch5 BYTE "Checksum",0
s_ch6 BYTE "Parola",0
s_ch7 BYTE "Özel",0
s_bt0 BYTE "Yeniden hesapla",0
s_bt1 BYTE "Görünenlerin hepsini seç",0
s_bt2 BYTE "Görünenlerin seçimini kaldır",0
s_bt3 BYTE "Seçili sonuçların tümünü kopyala",0
s_bt4 BYTE "Hex çıktısı: büyük / küçük harf",0
s_catCrypto BYTE "KRİPTO",0
s_catLegacy BYTE "ESKİ",0
s_catFast   BYTE "HIZLI",0
s_catCheck  BYTE "CHECKSUM",0
s_catPass   BYTE "PAROLA",0
s_catSpec   BYTE "ÖZEL",0
s_fSSE  BYTE "●  SSE4.2",0
s_fSHA  BYTE "●  SHA-NI",0
s_fAVX2 BYTE "●  AVX2",0
s_fAVX5 BYTE "●  AVX-512",0
w_icoFile  WORD 0E8E5h,0
w_icoCopy  WORD 0E8C8h,0
w_icoCheck WORD 0E73Eh,0
w_icoSrch  WORD 0E721h,0
w_icoBtn   WORD 0E72Ch,0, 0E762h,0, 0E8E6h,0, 0E8C8h,0     ; refresh, select all, clear, copy

; default selection when no settings file exists
d0 BYTE "SHA-256",0
d1 BYTE "SHA-512",0
d2 BYTE "SHA3-256",0
d3 BYTE "SHA3-512",0
d4 BYTE "BLAKE3",0
d5 BYTE "BLAKE2b-512",0
d6 BYTE "MD5",0
d7 BYTE "SHA-1",0
d8 BYTE "CRC-32/ISO-HDLC",0
d9 BYTE "CRC-32C",0
d10 BYTE "xxHash64",0
d11 BYTE "XXH3-128",0
ALIGN 8
defSel   QWORD OFFSET d0, OFFSET d1, OFFSET d2, OFFSET d3, OFFSET d4, OFFSET d5
         QWORD OFFSET d6, OFFSET d7, OFFSET d8, OFFSET d9, OFFSET d10, OFFSET d11, 0
catLabel QWORD OFFSET s_catCrypto, OFFSET s_catLegacy, OFFSET s_catFast, OFFSET s_catCheck, OFFSET s_catPass, OFFSET s_catSpec
chipName QWORD OFFSET s_ch0, OFFSET s_ch1, OFFSET s_ch2, OFFSET s_ch3, OFFSET s_ch4, OFFSET s_ch5, OFFSET s_ch6, OFFSET s_ch7
btnTip   QWORD OFFSET s_bt0, OFFSET s_bt1, OFFSET s_bt2, OFFSET s_bt3, OFFSET s_bt4
featLbl  QWORD OFFSET s_fSSE, OFFSET s_fSHA, OFFSET s_fAVX2, OFFSET s_fAVX5
featBit  DWORD HF_SSE42, HF_SHANI, HF_AVX2, HF_AVX512

.code

; eax = round(ecx * dpi / 96)    (clobbers ecx, edx)
S PROC
    mov  eax, ecx
    imul eax, g_dpi
    add  eax, 48
    cdq
    mov  ecx, 96
    idiv ecx
    ret
S ENDP

; u2w(rcx utf8, rdx wbuf, r8d cch)
u2w PROC FRAME
    sub  rsp, 56
    .allocstack 56
    .endprolog
    mov  [rsp+32], rdx
    mov  [rsp+40], r8
    mov  r8, rcx
    mov  ecx, 65001
    xor  edx, edx
    mov  r9d, -1
    call MultiByteToWideChar
    add  rsp, 56
    ret
u2w ENDP

; w2u(rcx wide, rdx utf8 buf, r8d cb)
w2u PROC FRAME
    sub  rsp, 72
    .allocstack 72
    .endprolog
    mov  [rsp+32], rdx
    mov  [rsp+40], r8
    mov  QWORD PTR [rsp+48], 0
    mov  QWORD PTR [rsp+56], 0
    mov  r8, rcx
    mov  ecx, 65001
    xor  edx, edx
    mov  r9d, -1
    call WideCharToMultiByte
    add  rsp, 72
    ret
w2u ENDP

; rax = mkfont(ecx dip, edx weight, r8 utf8 face)
mkfont PROC FRAME
    SAVE_ALL 0F8h
    mov  ebx, edx
    mov  rsi, r8
    call S
    neg  eax
    mov  r12d, eax
    mov  rcx, rsi
    lea  rdx, [rsp+70h]
    mov  r8d, 64
    call u2w
    mov  ecx, r12d
    xor  edx, edx
    xor  r8d, r8d
    xor  r9d, r9d
    mov  QWORD PTR [rsp+32], rbx
    mov  QWORD PTR [rsp+40], 0
    mov  QWORD PTR [rsp+48], 0
    mov  QWORD PTR [rsp+56], 0
    mov  QWORD PTR [rsp+64], 1
    mov  QWORD PTR [rsp+72], 0
    mov  QWORD PTR [rsp+80], 0
    mov  QWORD PTR [rsp+88], 5
    mov  QWORD PTR [rsp+96], 0
    lea  rax, [rsp+70h]
    mov  [rsp+104], rax
    call CreateFontW
    RESTORE_ALL 0F8h
    ret
mkfont ENDP

FONT MACRO var, dip, weight, face
    mov  rcx, var
    test rcx, rcx
    jz   @F
    call DeleteObject
@@:
    mov  ecx, dip
    mov  edx, weight
    lea  r8, face
    call mkfont
    mov  var, rax
ENDM

create_fonts PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    FONT fTitle,   30, 600, face_disp
    FONT fSubT,    14, 400, face_text
    FONT fBody,    14, 400, face_text
    FONT fBold,    14, 600, face_text
    FONT fBig,     16, 600, face_text
    FONT fMono,    14, 400, face_mono
    FONT fSmall,   12, 400, face_text
    FONT fPill,    10, 700, face_text
    FONT fIcon,    16, 400, face_icon
    FONT fIconBig, 32, 400, face_icon
    FONT fIconSm,  12, 700, face_icon
    add  rsp, 40
    ret
create_fonts ENDP

; eax = width in px of wide string rcx (edx = length or -1) in font r8
text_width PROC FRAME
    SAVE_ALL 48h
    mov  rsi, rcx
    mov  ebx, edx
    mov  rcx, g_memDC
    mov  rdx, r8
    call SelectObject
    cmp  ebx, -1
    jne  @F
    mov  rcx, rsi
    call lstrlenW
    mov  ebx, eax
@@: mov  rcx, g_memDC
    mov  rdx, rsi
    mov  r8d, ebx
    lea  r9, [rsp+40h]
    call GetTextExtentPoint32W
    mov  eax, [rsp+40h]
    mov  edx, [rsp+44h]
    RESTORE_ALL 48h
    ret
text_width ENDP

text_width8 PROC FRAME
    SAVE_ALL 828h
    mov  r12, r8
    lea  rdx, [rsp+28h]
    mov  r8d, 1000
    call u2w
    lea  rcx, [rsp+28h]
    mov  edx, -1
    mov  r8, r12
    call text_width
    RESTORE_ALL 828h
    ret
text_width8 ENDP

invalidate PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rcx, g_hwnd
    xor  edx, edx
    xor  r8d, r8d
    call InvalidateRect
    add  rsp, 40
    ret
invalidate ENDP

; ---------------- rows / filters ----------------
; eax = 1 if name (rcx utf8) contains srch8 (ASCII case-insensitive)
name_match PROC
    lea  r10, srch8
    cmp  BYTE PTR [r10], 0
    je   yes
start_pos:
    cmp  BYTE PTR [rcx], 0
    je   no
    xor  r8d, r8d
cmpl:
    movzx eax, BYTE PTR [r10+r8]
    test al, al
    jz   yes
    movzx edx, BYTE PTR [rcx+r8]
    test dl, dl
    jz   no
    cmp  al, 'A'
    jb   @F
    cmp  al, 'Z'
    ja   @F
    or   al, 20h
@@: cmp  dl, 'A'
    jb   @F
    cmp  dl, 'Z'
    ja   @F
    or   dl, 20h
@@: cmp  al, dl
    jne  nextpos
    inc  r8d
    jmp  cmpl
nextpos:
    inc  rcx
    jmp  start_pos
yes:
    mov  eax, 1
    ret
no: xor  eax, eax
    ret
name_match ENDP

; rebuild visible list + row heights + content height
build_rows PROC FRAME
    SAVE_ALL 28h
    xor  r12d, r12d                     ; visible count
    xor  ebx, ebx                       ; algorithm index
    xor  r13d, r13d                     ; running top
alp:cmp  ebx, ALGO_COUNT
    jae  done
    mov  eax, ebx
    imul eax, SIZEOF ALGO
    lea  rsi, ALGO_TABLE
    add  rsi, rax
    ; chip filter
    mov  eax, g_chip
    test eax, eax
    jnz  @F
    lea  rcx, ALGO_EN
    cmp  BYTE PTR [rcx+rbx], 0
    je   skip
    jmp  chip_ok
@@: cmp  eax, 1
    je   chip_ok
    sub  eax, 2
    cmp  [rsi].ALGO.acat, eax
    jne  skip
chip_ok:
    cmp  g_smode, 1
    jne  @F
    mov  rcx, [rsi].ALGO.aname
    call name_match
    test eax, eax
    jz   skip
@@: lea  rcx, vis
    mov  [rcx+r12*4], ebx
    lea  rcx, rowTop
    mov  [rcx+r12*4], r13d
    ; height: lines of hex in the hash column
    mov  eax, [rsi].ALGO.aout
    add  eax, eax                       ; hex chars
    mov  ecx, L_hashW
    xor  edx, edx
    mov  r8d, g_monoW
    test r8d, r8d
    jnz  @F
    inc  r8d
@@: mov  r9d, eax
    mov  eax, ecx
    div  r8d                            ; chars per line
    cmp  eax, 8
    jge  @F
    mov  eax, 8
@@: mov  ecx, eax
    mov  eax, r9d
    add  eax, ecx
    dec  eax
    xor  edx, edx
    div  ecx                            ; lines
    imul eax, g_monoH
    add  eax, kk22
    cmp  eax, L_baseH
    jge  @F
    mov  eax, L_baseH
@@: add  r13d, eax
    inc  r12d
skip:
    inc  ebx
    jmp  alp
done:
    lea  rcx, rowTop
    mov  [rcx+r12*4], r13d
    mov  g_visN, r12d
    add  r13d, kk12
    mov  g_contentH, r13d
    call clamp_scroll
    RESTORE_ALL 28h
    ret
build_rows ENDP

clamp_scroll PROC
    mov  eax, g_contentH
    sub  eax, L_listH
    jg   @F
    xor  eax, eax
@@: mov  ecx, g_scroll
    cmp  ecx, eax
    jle  @F
    mov  ecx, eax
@@: test ecx, ecx
    jge  @F
    xor  ecx, ecx
@@: mov  g_scroll, ecx
    ret
clamp_scroll ENDP

; visible index ecx -> rx, ry, rw, rh
row_rect PROC
    mov  eax, L_listX
    add  eax, kk6
    mov  rx, eax
    mov  eax, L_listW
    sub  eax, kk12
    mov  rw, eax
    lea  r8, rowTop
    mov  eax, [r8+rcx*4+4]
    sub  eax, [r8+rcx*4]
    sub  eax, kk4
    mov  rh, eax
    mov  eax, [r8+rcx*4]
    add  eax, L_listY
    add  eax, kk6
    sub  eax, g_scroll
    mov  ry, eax
    ret
row_rect ENDP

; chip labels with counts
build_chip_labels PROC FRAME
    SAVE_ALL 48h                        ; counts @28h (8 dwords)
    xor  eax, eax
    lea  rdi, [rsp+28h]
    mov  ecx, 8
    rep  stosd
    xor  ebx, ebx
cl1:cmp  ebx, ALGO_COUNT
    jae  cl2
    lea  rcx, ALGO_EN
    movzx eax, BYTE PTR [rcx+rbx]
    add  [rsp+28h], eax
    mov  eax, ebx
    imul eax, SIZEOF ALGO
    lea  rcx, ALGO_TABLE
    mov  eax, [rcx+rax].ALGO.acat
    inc  DWORD PTR [rsp+30h+rax*4]
    inc  ebx
    jmp  cl1
cl2:mov  eax, ALGO_COUNT
    mov  [rsp+2Ch], eax
    xor  ebx, ebx
cl3:lea  rcx, chipLbl
    mov  eax, ebx
    shl  eax, 6
    add  rcx, rax
    lea  rdx, s_chipFmt
    lea  rax, chipName
    mov  r8, [rax+rbx*8]
    mov  r9d, [rsp+28h+rbx*4]
    call wsprintfA
    inc  ebx
    cmp  ebx, NCHIP
    jb   cl3
    RESTORE_ALL 48h
    ret
build_chip_labels ENDP

measure_mono PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    lea  rcx, wTmp
    mov  DWORD PTR [rcx], 30h           ; "0"
    mov  edx, 1
    mov  r8, fMono
    call text_width
    mov  g_monoW, eax
    mov  g_monoH, edx
    add  rsp, 40
    ret
measure_mono ENDP

do_layout PROC FRAME
    SAVE_ALL 88h
    SV kk1, 1
    SV kk2, 2
    SV kk3, 3
    SV kk4, 4
    SV kk5, 5
    SV kk6, 6
    SV kk7, 7
    SV kk8, 8
    SV kk9, 9
    SV kk10, 10
    SV kk11, 11
    SV kk12, 12
    SV kk14, 14
    SV kk16, 16
    SV kk18, 18
    SV kk20, 20
    SV kk22, 22
    SV kk24, 24
    SV kk26, 26
    SV kk28, 28
    SV kk32, 32
    SV kk36, 36
    SV kk40, 40
    SV kk44, 44
    SV kk46, 46
    SV kk48, 48
    SV kk62, 62
    SV kk76, 76
    SV kk84, 84
    SV kk86, 86
    SV kk88, 88
    SV kk90, 90
    SV kk140, 140
    SV kk330, 330
    SV kk340, 340
    SV L_baseH, 52
    call measure_mono

    SV L_pad, 28
    mov  eax, L_pad
    mov  L_tabX, eax
    mov  L_dropX, eax
    mov  L_listX, eax
    SV L_tabY, 100
    SV L_tabW, 108
    SV L_tabH, 40
    SV L_dropY, 156
    SV L_dropH, 116
    SV L_chipH, 32
    mov  eax, g_cw
    sub  eax, L_pad
    sub  eax, L_pad
    mov  L_dropW, eax
    mov  L_listW, eax
    ; search box: right of the tabs, up to 420 DIP
    SV esi, 420
    mov  eax, L_tabW
    add  eax, eax
    add  eax, kk24
    add  eax, L_tabX                    ; left limit
    mov  ecx, g_cw
    sub  ecx, L_pad
    sub  ecx, eax                       ; available
    cmp  ecx, esi
    jle  @F
    mov  ecx, esi
@@: mov  L_srchW, ecx
    mov  eax, g_cw
    sub  eax, L_pad
    sub  eax, ecx
    mov  L_srchX, eax

    mov  ebx, L_dropY
    add  ebx, L_dropH
    mov  eax, ebx
    add  eax, kk8
    mov  L_progY, eax
    lea  eax, [rbx]
    add  eax, kk20
    mov  L_chipY, eax
    add  eax, L_chipH
    add  eax, kk12
    mov  L_listY, eax
    SV esi, 44
    mov  eax, g_ch
    sub  eax, esi
    mov  L_footY, eax
    sub  eax, L_listY
    cmp  eax, L_baseH
    jge  @F
    mov  eax, L_baseH
@@: mov  L_listH, eax
    ; hash column
    mov  eax, kk340
    mov  L_hashX, eax
    mov  eax, L_listW
    sub  eax, kk12                      ; row width
    sub  eax, kk340
    sub  eax, kk48
    cmp  eax, kk140
    jge  @F
    mov  eax, kk140
@@: mov  L_hashW, eax

    ; chips
    call build_chip_labels
    mov  r12d, L_pad
    xor  ebx, ebx
chl:lea  rcx, chipLbl
    mov  eax, ebx
    shl  eax, 6
    add  rcx, rax
    mov  r8, fSmall
    call text_width8
    add  eax, kk28
    lea  rcx, chipX
    mov  [rcx+rbx*4], r12d
    lea  rcx, chipW
    mov  [rcx+rbx*4], eax
    add  r12d, eax
    add  r12d, kk8
    inc  ebx
    cmp  ebx, NCHIP
    jb   chl
    ; icon buttons from the right
    mov  r12d, g_cw
    sub  r12d, L_pad
    mov  ebx, NBTN-1
btl:sub  r12d, L_chipH
    lea  rcx, btnX
    mov  [rcx+rbx*4], r12d
    sub  r12d, kk6
    dec  ebx
    jns  btl

    ; child controls
    mov  rcx, g_hEdit
    test rcx, rcx
    jz   noedit
    mov  edx, L_dropX
    add  edx, kk16
    mov  r8d, L_dropY
    add  r8d, kk12
    mov  r9d, L_dropW
    sub  r9d, kk32
    mov  eax, L_dropH
    sub  eax, kk24
    mov  QWORD PTR [rsp+32], rax
    mov  QWORD PTR [rsp+40], 1
    call MoveWindow
    ; search edit: centered vertically in its card
    mov  rcx, g_hSearch
    mov  edx, L_srchX
    add  edx, kk40
    mov  eax, L_srchW
    sub  eax, kk40
    sub  eax, kk12
    mov  r9d, eax
    mov  eax, L_tabH
    sub  eax, g_monoH
    sub  eax, kk4
    sar  eax, 1
    add  eax, L_tabY
    mov  r8d, eax
    mov  eax, g_monoH
    add  eax, kk4
    mov  QWORD PTR [rsp+32], rax
    mov  QWORD PTR [rsp+40], 1
    call MoveWindow
noedit:
    call build_rows
    RESTORE_ALL 88h
    ret
do_layout ENDP

; theme toggle button -> tx,ty,tw,th (top right of the header)
theme_btn_rect PROC
    mov  eax, kk40
    mov  tw, eax
    mov  th, eax
    mov  eax, g_cw
    sub  eax, L_pad
    sub  eax, kk40
    mov  tx, eax
    mov  eax, kk28
    mov  ty, eax
    ret
theme_btn_rect ENDP

; scroll thumb of the result list -> tx,ty,tw,th ; eax = 1 if the list scrolls
thumb_rect PROC
    xor  eax, eax
    mov  ecx, g_contentH
    cmp  ecx, L_listH
    jle  done
    mov  eax, L_listH
    imul eax, L_listH
    xor  edx, edx
    div  g_contentH
    cmp  eax, kk24
    jge  @F
    mov  eax, kk24
@@: mov  th, eax
    mov  eax, L_listH
    sub  eax, th
    imul eax, g_scroll
    mov  ecx, g_contentH
    sub  ecx, L_listH
    xor  edx, edx
    div  ecx
    add  eax, L_listY
    mov  ty, eax
    mov  eax, kk3
    cmp  g_drag, 0
    jne  wide
    cmp  g_hover, H_SCROLL
    jne  @F
wide:
    mov  eax, kk6
@@: mov  tw, eax
    mov  eax, L_listX
    add  eax, L_listW
    sub  eax, kk4
    sub  eax, tw
    mov  tx, eax
    mov  eax, 1
done:
    ret
thumb_rect ENDP

; tab i (ecx) -> tx,ty,tw,th
tab_rect PROC
    mov  eax, L_tabW
    imul eax, ecx
    add  eax, L_tabX
    add  eax, kk4
    mov  tx, eax
    mov  eax, L_tabY
    add  eax, kk4
    mov  ty, eax
    mov  eax, L_tabW
    mov  tw, eax
    mov  eax, L_tabH
    sub  eax, kk8
    mov  th, eax
    ret
tab_rect ENDP

; ---------------- GDI+ shapes ----------------
build_path PROC FRAME
    SAVE_ALL 58h
    mov  r12d, ecx
    mov  r13d, edx
    mov  r14d, r8d
    mov  r15d, r9d
    mov  esi, g_rad
    add  esi, esi
    cmp  esi, r14d
    jle  @F
    mov  esi, r14d
@@: cmp  esi, r15d
    jle  @F
    mov  esi, r15d
@@: cmp  esi, 1
    jge  @F
    mov  esi, 1
@@: xor  ecx, ecx
    lea  rdx, [rsp+48h]
    call GdipCreatePath
    mov  rbx, [rsp+48h]
    mov  rcx, rbx
    mov  edx, r12d
    mov  r8d, r13d
    mov  r9d, esi
    mov  DWORD PTR [rsp+32], esi
    mov  DWORD PTR [rsp+40], 43340000h
    mov  DWORD PTR [rsp+48], 42B40000h
    call GdipAddPathArcI
    mov  rcx, rbx
    lea  edx, [r12+r14]
    sub  edx, esi
    mov  r8d, r13d
    mov  r9d, esi
    mov  DWORD PTR [rsp+32], esi
    mov  DWORD PTR [rsp+40], 43870000h
    mov  DWORD PTR [rsp+48], 42B40000h
    call GdipAddPathArcI
    mov  rcx, rbx
    lea  edx, [r12+r14]
    sub  edx, esi
    lea  r8d, [r13+r15]
    sub  r8d, esi
    mov  r9d, esi
    mov  DWORD PTR [rsp+32], esi
    mov  DWORD PTR [rsp+40], 0
    mov  DWORD PTR [rsp+48], 42B40000h
    call GdipAddPathArcI
    mov  rcx, rbx
    mov  edx, r12d
    lea  r8d, [r13+r15]
    sub  r8d, esi
    mov  r9d, esi
    mov  DWORD PTR [rsp+32], esi
    mov  DWORD PTR [rsp+40], 42B40000h
    mov  DWORD PTR [rsp+48], 42B40000h
    call GdipAddPathArcI
    mov  rcx, rbx
    call GdipClosePathFigure
    mov  rax, rbx
    RESTORE_ALL 58h
    ret
build_path ENDP

fill_round PROC FRAME
    SAVE_ALL 48h
    call build_path
    mov  rbx, rax
    mov  ecx, g_argb
    lea  rdx, [rsp+40h]
    call GdipCreateSolidFill
    mov  rcx, g_gfx
    mov  rdx, [rsp+40h]
    mov  r8, rbx
    call GdipFillPath
    mov  rcx, [rsp+40h]
    call GdipDeleteBrush
    mov  rcx, rbx
    call GdipDeletePath
    RESTORE_ALL 48h
    ret
fill_round ENDP

stroke_round PROC FRAME
    SAVE_ALL 48h
    call build_path
    mov  rbx, rax
    mov  ecx, g_argb
    mov  eax, 3F800000h
    movd xmm1, eax
    mov  r8d, 2
    lea  r9, [rsp+40h]
    call GdipCreatePen1
    cmp  g_dash, 0
    je   @F
    mov  rcx, [rsp+40h]
    mov  edx, 1                         ; DashStyleDash
    call GdipSetPenDashStyle
@@: mov  rcx, g_gfx
    mov  rdx, [rsp+40h]
    mov  r8, rbx
    call GdipDrawPath
    mov  rcx, [rsp+40h]
    call GdipDeletePen
    mov  rcx, rbx
    call GdipDeletePath
    RESTORE_ALL 48h
    ret
stroke_round ENDP

; ---------------- text ----------------
draw_textw PROC FRAME
    SAVE_ALL 48h
    mov  rsi, rcx
    mov  rdi, rdx
    mov  r12d, r8d
    mov  rcx, g_memDC
    mov  rdx, r9
    call SelectObject
    mov  rcx, g_memDC
    mov  edx, r12d
    call SetTextColor
    mov  rcx, g_memDC
    mov  rdx, rsi
    mov  r8d, -1
    mov  r9, rdi
    mov  eax, g_dtf
    or   eax, DT_NOPREFIX
    mov  QWORD PTR [rsp+32], rax
    call DrawTextW
    RESTORE_ALL 48h
    ret
draw_textw ENDP

draw_text8 PROC FRAME
    SAVE_ALL 878h
    mov  rdi, rdx
    mov  r12d, r8d
    mov  r13, r9
    lea  rdx, [rsp+70h]
    mov  r8d, 1000
    call u2w
    lea  rcx, [rsp+70h]
    mov  rdx, rdi
    mov  r8d, r12d
    mov  r9, r13
    call draw_textw
    RESTORE_ALL 878h
    ret
draw_text8 ENDP

; ---------------- painting ----------------
paint_shapes PROC FRAME
    SAVE_ALL 88h
    ; theme toggle
    cmp  g_hover, H_THEME
    jne  @F
    call theme_btn_rect
    SHAPE fill_round, tx, ty, tw, th, kk10, T_hover
@@: ; segmented tabs
    mov  r14d, L_tabW
    add  r14d, r14d
    add  r14d, kk8
    SHAPE fill_round, L_tabX, L_tabY, r14d, L_tabH, kk10, T_card
    xor  ebx, ebx
tabs:
    mov  ecx, ebx
    call tab_rect
    cmp  ebx, g_mode
    jne  tab_unsel
    SHAPE fill_round, tx, ty, tw, th, kk7, T_tabSel
    mov  r12d, tw
    shr  r12d, 1
    add  r12d, tx
    sub  r12d, kk8
    mov  r13d, ty
    add  r13d, th
    sub  r13d, kk6
    SHAPE fill_round, r12d, r13d, kk16, kk3, kk1, A_ACCENT
    jmp  tab_next
tab_unsel:
    lea  eax, [rbx+1]
    cmp  eax, g_hover
    jne  tab_next
    SHAPE fill_round, tx, ty, tw, th, kk7, T_hover
tab_next:
    inc  ebx
    cmp  ebx, 2
    jb   tabs

    ; search card
    mov  edi, T_border
    call GetFocus
    cmp  rax, g_hSearch
    jne  @F
    mov  edi, A_ACCENT
@@: SHAPE fill_round, L_srchX, L_tabY, L_srchW, L_tabH, kk10, T_card
    mov  r12d, L_srchW
    dec  r12d
    mov  r13d, L_tabH
    dec  r13d
    SHAPE stroke_round, L_srchX, L_tabY, r12d, r13d, kk10, edi

    ; input card
    mov  esi, T_card
    mov  edi, T_border
    cmp  g_mode, 0
    jne  @F
    cmp  g_hover, H_DROP
    jne  @F
    mov  esi, T_cardHover
    mov  edi, A_ACCENT
@@: SHAPE fill_round, L_dropX, L_dropY, L_dropW, L_dropH, kk12, esi
    ; empty drop zone: dashed outline invites a drop
    cmp  g_mode, 0
    jne  @F
    mov  eax, g_busy
    or   eax, g_hasFile
    jnz  @F
    mov  g_dash, 1
    cmp  g_hover, H_DROP
    je   @F
    mov  edi, T_cbOff
@@: mov  r12d, L_dropW
    dec  r12d
    mov  r13d, L_dropH
    dec  r13d
    SHAPE stroke_round, L_dropX, L_dropY, r12d, r13d, kk12, edi
    mov  g_dash, 0

    ; progress
    cmp  g_busy, 0
    je   noprog
    SHAPE fill_round, L_dropX, L_progY, L_dropW, kk6, kk3, T_border
    mov  r12d, L_dropW
    mov  rcx, g_total
    test rcx, rcx
    jz   @F
    mov  rax, g_done
    movsxd rdx, L_dropW
    imul rax, rdx
    xor  edx, edx
    div  rcx
    mov  r12d, eax
@@: cmp  r12d, kk4
    jge  @F
    mov  r12d, kk4
@@: SHAPE fill_round, L_dropX, L_progY, r12d, kk6, kk3, A_ACCENT
noprog:

    ; chips
    xor  ebx, ebx
chs:lea  rcx, chipX
    mov  r12d, [rcx+rbx*4]
    lea  rcx, chipW
    mov  r13d, [rcx+rbx*4]
    mov  esi, T_card
    lea  eax, [rbx+H_CHIP]
    cmp  eax, g_hover
    jne  @F
    mov  esi, T_hover
@@: cmp  ebx, g_chip
    jne  @F
    mov  esi, T_chipSel
@@: mov  r14d, L_chipH
    shr  r14d, 1
    SHAPE fill_round, r12d, L_chipY, r13d, L_chipH, r14d, esi
    cmp  ebx, g_chip
    jne  @F
    mov  eax, r13d
    dec  eax
    mov  ecx, L_chipH
    dec  ecx
    mov  r15d, ecx
    mov  r13d, eax
    SHAPE stroke_round, r12d, L_chipY, r13d, r15d, r14d, A_ACCENT
@@: inc  ebx
    cmp  ebx, NCHIP
    jb   chs
    ; icon buttons
    xor  ebx, ebx
btsl:cmp  ebx, 0
    jne  @F
    cmp  g_mode, 0                      ; "recompute" only for a loaded file
    jne  btn_next
    cmp  g_hasFile, 0
    je   btn_next
@@: lea  rcx, btnX
    mov  r12d, [rcx+rbx*4]
    mov  esi, T_card
    lea  eax, [rbx+H_BTN]
    cmp  eax, g_hover
    jne  @F
    mov  esi, T_border
@@: SHAPE fill_round, r12d, L_chipY, L_chipH, L_chipH, kk8, esi
btn_next:
    inc  ebx
    cmp  ebx, NBTN
    jb   btsl

    ; results card
    SHAPE fill_round, L_listX, L_listY, L_listW, L_listH, kk12, T_list
    mov  r12d, L_listW
    dec  r12d
    mov  r13d, L_listH
    dec  r13d
    SHAPE stroke_round, L_listX, L_listY, r12d, r13d, kk12, T_listBorder

    mov  rcx, g_gfx
    mov  edx, L_listX
    mov  r8d, L_listY
    mov  r9d, L_listW
    mov  eax, L_listH
    mov  DWORD PTR [rsp+32], eax
    mov  DWORD PTR [rsp+40], 0
    call GdipSetClipRectI

    xor  ebx, ebx
rows:
    cmp  ebx, g_visN
    jae  rows_done
    mov  ecx, ebx
    call row_rect
    mov  eax, ry
    add  eax, rh
    cmp  eax, L_listY
    jle  row_next
    mov  eax, L_listY
    add  eax, L_listH
    cmp  ry, eax
    jge  rows_done
    lea  rcx, vis
    mov  r15d, [rcx+rbx*4]              ; algorithm index
    ; match highlight / hover
    cmp  g_smode, 2
    jne  nomatch
    mov  eax, r15d
    imul eax, RESSLOT
    lea  rcx, results
    add  rcx, rax
    cmp  WORD PTR [rcx], 0
    je   nomatch
    lea  rdx, g_srchW
    call lstrcmpiW
    test eax, eax
    jnz  nomatch
    SHAPE fill_round, rx, ry, rw, rh, kk8, 2E6CCB5Fh
    mov  r12d, rw
    dec  r12d
    mov  r13d, rh
    dec  r13d
    SHAPE stroke_round, rx, ry, r12d, r13d, kk8, 0FF6CCB5Fh
    jmp  rowdeco
nomatch:
    lea  eax, [rbx+H_ROW]
    cmp  eax, g_hover
    jne  rowdeco
    SHAPE fill_round, rx, ry, rw, rh, kk8, T_rowHover
rowdeco:
    ; checkbox
    mov  r12d, rx
    add  r12d, kk14
    mov  r13d, rh
    shr  r13d, 1
    add  r13d, ry
    sub  r13d, kk9
    lea  rcx, ALGO_EN
    cmp  BYTE PTR [rcx+r15], 0
    je   cb_off
    SHAPE fill_round, r12d, r13d, kk18, kk18, kk4, A_ACCENT
    jmp  cb_done
cb_off:
    mov  eax, kk18
    dec  eax
    mov  r14d, eax
    SHAPE stroke_round, r12d, r13d, r14d, r14d, kk4, T_cbOff
cb_done:
    ; category pill
    mov  eax, r15d
    imul eax, SIZEOF ALGO
    lea  rcx, ALGO_TABLE
    mov  eax, [rcx+rax].ALGO.acat
    lea  rcx, catFill
    mov  esi, [rcx+rax*4]
    mov  r12d, rx
    add  r12d, kk46
    mov  r13d, rh
    shr  r13d, 1
    add  r13d, ry
    sub  r13d, kk10
    SHAPE fill_round, r12d, r13d, kk76, kk20, kk10, esi
row_next:
    inc  ebx
    jmp  rows
rows_done:
    ; scroll thumb
    call thumb_rect
    test eax, eax
    jz   noscr
    mov  eax, tw
    shr  eax, 1
    mov  r14d, eax
    SHAPE fill_round, tx, ty, tw, th, r14d, T_scroll
noscr:
    mov  rcx, g_gfx
    call GdipResetClip
    RESTORE_ALL 88h
    ret
paint_shapes ENDP

paint_texts PROC FRAME
    SAVE_ALL 88h
    mov  r14d, g_cw
    sub  r14d, L_pad

    ; header
    SETRC rc, L_pad, kk22, r14d, kk62
    TXT8 s_title, rc, C_WHITE, fTitle, DT_SINGLELINE
    mov  eax, kk62
    add  eax, kk28
    SETRC rc, L_pad, kk62, r14d, eax
    lea  rcx, tmp8
    lea  rdx, s_subtitle
    mov  r8d, ALGO_COUNT
    call wsprintfA
    TXT8 tmp8, rc, C_GREY, fSubT, DT_SINGLELINE OR DT_END_ELLIPSIS
    ; theme toggle icon (sun = switch to light, moon = switch to dark)
    call theme_btn_rect
    mov  r12d, tx
    add  r12d, tw
    mov  r13d, ty
    add  r13d, th
    SETRC rc, tx, ty, r12d, r13d
    lea  rsi, w_icoSun
    lea  rax, w_icoMoon
    cmp  g_light, 0
    cmovne rsi, rax
    mov  edi, C_GREY
    cmp  g_hover, H_THEME
    jne  @F
    mov  edi, C_WHITE
@@: TXTW rsi, rc, edi, fIcon, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE

    ; tabs
    xor  ebx, ebx
tl: mov  ecx, ebx
    call tab_rect
    mov  r12d, tx
    add  r12d, tw
    mov  r13d, ty
    add  r13d, th
    sub  r13d, kk2
    SETRC rc, tx, ty, r12d, r13d
    lea  rsi, s_tabFile
    lea  rax, s_tabText
    test ebx, ebx
    cmovnz rsi, rax
    mov  edi, C_GREY
    mov  r15, fBody
    cmp  ebx, g_mode
    jne  @F
    mov  edi, C_WHITE
    mov  r15, fBold
@@: TXT8P rsi, rc, edi, r15, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
    inc  ebx
    cmp  ebx, 2
    jb   tl

    ; search icon
    mov  r12d, L_srchX
    add  r12d, kk12
    mov  r13d, r12d
    add  r13d, kk24
    mov  esi, L_tabY
    add  esi, L_tabH
    SETRC rc, r12d, L_tabY, r13d, esi
    lea  rax, w_icoSrch
    TXTW rax, rc, C_GREY, fIcon, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE

    ; input card content (file mode)
    cmp  g_mode, 0
    jne  card_done
    mov  r12d, L_dropX
    add  r12d, kk24
    mov  r13d, L_dropX
    add  r13d, kk76
    mov  r15d, L_dropY
    add  r15d, L_dropH
    SETRC rc, r12d, L_dropY, r13d, r15d
    lea  rax, w_icoFile
    TXTW rax, rc, C_ACCENT, fIconBig, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
    mov  r12d, L_dropX
    add  r12d, kk88
    mov  r13d, L_dropX
    add  r13d, L_dropW
    sub  r13d, kk24
    mov  ebx, L_dropH
    shr  ebx, 1
    add  ebx, L_dropY
    mov  esi, ebx
    sub  esi, kk28
    mov  edi, ebx
    sub  edi, kk2
    SETRC rc, r12d, esi, r13d, edi
    mov  esi, ebx
    add  esi, kk4
    mov  edi, ebx
    add  edi, kk26
    SETRC rc2, r12d, esi, r13d, edi
    mov  eax, g_busy
    or   eax, g_hasFile
    jnz  card_file
    TXT8 s_dropMain, rc, C_WHITE, fBig, DT_SINGLELINE OR DT_BOTTOM OR DT_END_ELLIPSIS
    TXT8 s_dropHint, rc2, C_GREY, fSmall, DT_SINGLELINE OR DT_END_ELLIPSIS
    jmp  card_done
card_file:
    TXTW g_fileName, rc, C_WHITE, fBig, DT_SINGLELINE OR DT_BOTTOM OR DT_END_ELLIPSIS
    cmp  g_busy, 0
    je   card_info
    ; live speed and time remaining
    lea  rcx, [rsp+70h]
    call QueryPerformanceCounter
    mov  rax, [rsp+70h]
    sub  rax, g_t0
    mov  rcx, 1000000
    mul  rcx
    div  g_qpf
    mov  rbx, rax                       ; elapsed microseconds
    test rbx, rbx
    jnz  @F
    inc  rbx
@@: mov  rax, g_done
    mov  rcx, 15625
    mul  rcx
    mov  rcx, 16384
    div  rcx
    xor  edx, edx
    div  rbx
    mov  rsi, rax                       ; MB/s
    xor  edi, edi                       ; seconds remaining
    mov  rcx, g_done
    test rcx, rcx
    jz   @F
    mov  rax, g_total
    sub  rax, rcx
    jbe  @F
    mul  rbx
    div  rcx
    xor  edx, edx
    mov  rcx, 1000000
    div  rcx
    lea  rdi, [rax+1]
@@: call count_enabled
    mov  [rsp+40], rax
    mov  eax, g_nThreads
    mov  [rsp+48], rax
    mov  [rsp+32], rdi
    mov  r9, rsi
    xor  r8d, r8d
    mov  rcx, g_total
    test rcx, rcx
    jz   @F
    mov  rax, g_done
    imul rax, rax, 100
    xor  edx, edx
    div  rcx
    mov  r8d, eax
@@: lea  rcx, tmp8
    lea  rdx, s_progress
    call wsprintfA
    TXT8 tmp8, rc2, C_ACCENT, fSmall, DT_SINGLELINE OR DT_END_ELLIPSIS
    jmp  card_done
card_info:
    lea  rax, g_info
    TXTW rax, rc2, C_GREY, fSmall, DT_SINGLELINE OR DT_END_ELLIPSIS
card_done:

    ; chips
    xor  ebx, ebx
ctl:lea  rcx, chipX
    mov  r12d, [rcx+rbx*4]
    lea  rcx, chipW
    mov  r13d, [rcx+rbx*4]
    add  r13d, r12d
    mov  esi, L_chipY
    add  esi, L_chipH
    SETRC rc, r12d, L_chipY, r13d, esi
    mov  edi, C_GREY
    cmp  ebx, g_chip
    jne  @F
    mov  edi, C_ACCENT
@@: lea  rsi, chipLbl
    mov  eax, ebx
    shl  eax, 6
    add  rsi, rax
    TXT8P rsi, rc, edi, fSmall, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
    inc  ebx
    cmp  ebx, NCHIP
    jb   ctl
    ; button icons
    xor  ebx, ebx
bil:test ebx, ebx
    jnz  @F
    cmp  g_mode, 0
    jne  bi_next
    cmp  g_hasFile, 0
    je   bi_next
@@: lea  rcx, btnX
    mov  r12d, [rcx+rbx*4]
    mov  r13d, r12d
    add  r13d, L_chipH
    mov  esi, L_chipY
    add  esi, L_chipH
    SETRC rc, r12d, L_chipY, r13d, esi
    mov  edi, C_GREY
    lea  eax, [rbx+H_BTN]
    cmp  eax, g_hover
    jne  @F
    mov  edi, C_WHITE
@@: cmp  ebx, 4
    jne  bi_icon
    lea  rsi, s_caseLo                  ; hex case toggle shows the current case
    lea  rax, s_caseUp
    cmp  g_upper, 0
    cmovne rsi, rax
    TXT8P rsi, rc, edi, fMono, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
    jmp  bi_next
bi_icon:
    lea  rsi, w_icoBtn
    lea  rsi, [rsi+rbx*4]
    TXTW rsi, rc, edi, fIcon, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
bi_next:
    inc  ebx
    cmp  ebx, NBTN
    jb   bil

    ; rows (clipped to the list card)
    mov  rcx, g_memDC
    mov  edx, L_listX
    mov  r8d, L_listY
    mov  r9d, L_listX
    add  r9d, L_listW
    mov  eax, L_listY
    add  eax, L_listH
    mov  DWORD PTR [rsp+32], eax
    call IntersectClipRect

    xor  ebx, ebx
rl: cmp  ebx, g_visN
    jae  rows_done
    mov  ecx, ebx
    call row_rect
    mov  eax, ry
    add  eax, rh
    cmp  eax, L_listY
    jle  rnext
    mov  eax, L_listY
    add  eax, L_listH
    cmp  ry, eax
    jge  rows_done
    lea  rcx, vis
    mov  eax, [rcx+rbx*4]
    mov  [rsp+80h], eax                 ; algorithm index
    imul eax, SIZEOF ALGO
    lea  r15, ALGO_TABLE
    add  r15, rax                       ; ALGO*
    mov  eax, [rsp+80h]
    lea  rcx, ALGO_EN
    movzx eax, BYTE PTR [rcx+rax]
    mov  [rsp+84h], eax                 ; enabled
    ; checkmark
    test eax, eax
    jz   @F
    mov  r12d, rx
    add  r12d, kk14
    mov  r13d, r12d
    add  r13d, kk18
    mov  esi, rh
    shr  esi, 1
    add  esi, ry
    mov  edi, esi
    sub  esi, kk9
    add  edi, kk9
    SETRC rc, r12d, esi, r13d, edi
    lea  rax, w_icoCheck
    TXTW rax, rc, T_check, fIconSm, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
@@: ; pill label
    mov  r12d, rx
    add  r12d, kk46
    mov  r13d, r12d
    add  r13d, kk76
    mov  esi, rh
    shr  esi, 1
    add  esi, ry
    mov  edi, esi
    sub  esi, kk10
    add  edi, kk10
    SETRC rc, r12d, esi, r13d, edi
    mov  eax, [r15].ALGO.acat
    lea  rcx, catText
    mov  edi, [rcx+rax*4]
    lea  rcx, catLabel
    mov  rsi, [rcx+rax*8]
    TXT8P rsi, rc, edi, fPill, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
    ; name
    mov  r12d, rx
    add  r12d, kk140
    mov  r13d, rx
    add  r13d, kk330
    mov  esi, ry
    add  esi, rh
    SETRC rc, r12d, ry, r13d, esi
    mov  edi, C_WHITE
    cmp  DWORD PTR [rsp+84h], 0
    jne  @F
    mov  edi, C_GREY
@@: mov  rsi, [r15].ALGO.aname
    TXT8P rsi, rc, edi, fBold, DT_VCENTER OR DT_SINGLELINE OR DT_END_ELLIPSIS
    ; hash value
    mov  r12d, rx
    add  r12d, L_hashX
    mov  r13d, r12d
    add  r13d, L_hashW
    mov  esi, ry
    add  esi, rh
    SETRC rc, r12d, ry, r13d, esi
    cmp  DWORD PTR [rsp+84h], 0
    jne  @F
    TXT8 s_off, rc, C_DIM, fSmall, DT_VCENTER OR DT_SINGLELINE
    jmp  hash_done
@@: cmp  g_busy, 0
    je   @F
    TXT8 s_computing, rc, C_DIM, fMono, DT_VCENTER OR DT_SINGLELINE
    jmp  hash_done
@@: mov  eax, [rsp+80h]
    imul eax, RESSLOT
    lea  rdi, results
    add  rdi, rax
    cmp  WORD PTR [rdi], 0
    jne  @F
    TXT8 s_dash, rc, C_DIM, fMono, DT_VCENTER OR DT_SINGLELINE
    jmp  hash_done
@@: ; vertical centering from the known line count
    mov  eax, [r15].ALGO.aout
    add  eax, eax
    mov  ecx, L_hashW
    xor  edx, edx
    mov  r8d, g_monoW
    mov  r9d, eax
    mov  eax, ecx
    div  r8d
    cmp  eax, 8
    jge  @F
    mov  eax, 8
@@: mov  ecx, eax
    mov  eax, r9d
    add  eax, ecx
    dec  eax
    xor  edx, edx
    div  ecx
    imul eax, g_monoH                   ; text height
    mov  ecx, rh
    sub  ecx, eax
    sar  ecx, 1
    add  ecx, ry
    add  eax, ecx
    add  eax, kk2
    mov  esi, ecx
    mov  r15d, eax
    SETRC rc, r12d, esi, r13d, r15d
    TXTW rdi, rc, C_TEXT, fMono, DT_WORDBREAK OR DT_EDITCONTROL
hash_done:
    mov  r12d, rx
    add  r12d, rw
    mov  r13d, r12d
    sub  r12d, kk44
    sub  r13d, kk8
    mov  esi, ry
    add  esi, rh
    SETRC rc, r12d, ry, r13d, esi
    ; verified row: green check mark
    cmp  g_smode, 2
    jne  no_check
    mov  eax, [rsp+80h]
    imul eax, RESSLOT
    lea  rcx, results
    add  rcx, rax
    cmp  WORD PTR [rcx], 0
    je   no_check
    lea  rdx, g_srchW
    call lstrcmpiW
    test eax, eax
    jnz  no_check
    lea  rax, w_icoCheck
    TXTW rax, rc, C_GREEN, fIcon, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
    jmp  rnext
no_check:
    lea  eax, [rbx+H_ROW]
    cmp  eax, g_hover
    jne  rnext
    lea  rax, w_icoCopy
    TXTW rax, rc, C_GREY, fIcon, DT_CENTER OR DT_VCENTER OR DT_SINGLELINE
rnext:
    inc  ebx
    jmp  rl
rows_done:
    mov  rcx, g_memDC
    xor  edx, edx
    call SelectClipRgn
    ; empty state
    cmp  g_visN, 0
    jne  @F
    mov  r12d, L_listX
    add  r12d, L_listW
    mov  ebx, L_listH
    shr  ebx, 1
    add  ebx, L_listY                   ; middle of the list card
    mov  esi, ebx
    sub  esi, kk28
    SETRC rc, L_listX, esi, r12d, ebx
    TXT8 s_empty1, rc, C_GREY, fBig, DT_CENTER OR DT_SINGLELINE OR DT_BOTTOM
    mov  esi, ebx
    add  esi, kk6
    mov  edi, ebx
    add  edi, kk28
    SETRC rc, L_listX, esi, r12d, edi
    TXT8 s_empty2, rc, C_DIM, fSmall, DT_CENTER OR DT_SINGLELINE
@@:

    ; footer status
    mov  r12d, r14d
    sub  r12d, 380                      ; leave room for the feature list (scaled below)
    SV   eax, 380
    mov  r12d, r14d
    sub  r12d, eax
    SETRC rc, L_pad, L_footY, r12d, g_ch
    ; hovered button tooltip
    cmp  g_hover, H_THEME
    jne  @F
    lea  rsi, s_tipLight
    lea  rax, s_tipDark
    cmp  g_light, 0
    cmovne rsi, rax
    TXT8P rsi, rc, C_WHITE, fSmall, DT_SINGLELINE OR DT_VCENTER OR DT_END_ELLIPSIS
    jmp  feats
@@: mov  eax, g_hover
    sub  eax, H_BTN
    cmp  eax, NBTN
    jae  @F
    lea  rcx, btnTip
    mov  rsi, [rcx+rax*8]
    TXT8P rsi, rc, C_WHITE, fSmall, DT_SINGLELINE OR DT_VCENTER OR DT_END_ELLIPSIS
    jmp  feats
@@: cmp  g_toastOn, 0
    je   @F
    lea  rax, g_toast
    TXTW rax, rc, C_WHITE, fSmall, DT_SINGLELINE OR DT_VCENTER OR DT_END_ELLIPSIS
    jmp  feats
@@: cmp  g_smode, 2
    jne  ready
    cmp  g_matchN, 0
    je   nomat
    mov  eax, g_matchIdx
    imul eax, SIZEOF ALGO
    lea  rcx, ALGO_TABLE
    mov  r8, [rcx+rax].ALGO.aname
    lea  rcx, tmp8
    lea  rdx, s_match
    mov  r9d, g_matchN
    dec  r9d
    jz   @F
    lea  rdx, s_match2
@@: call wsprintfA
    TXT8 tmp8, rc, C_GREEN, fBold, DT_SINGLELINE OR DT_VCENTER OR DT_END_ELLIPSIS
    jmp  feats
nomat:
    mov  eax, g_mode
    or   eax, g_hasFile
    jz   ready                          ; nothing hashed yet
    TXT8 s_nomatch, rc, C_RED, fBold, DT_SINGLELINE OR DT_VCENTER OR DT_END_ELLIPSIS
    jmp  feats
ready:
    call count_enabled
    mov  r8d, eax
    mov  r9d, ALGO_COUNT
    lea  rcx, tmp8
    lea  rdx, s_ready
    call wsprintfA
    TXT8 tmp8, rc, C_GREY, fSmall, DT_SINGLELINE OR DT_VCENTER OR DT_END_ELLIPSIS
feats:
    mov  r12d, r14d
    mov  ebx, 3
fl: mov  r13d, r12d
    sub  r13d, kk86
    SETRC rc, r13d, L_footY, r12d, g_ch
    mov  edi, T_featOff
    lea  rcx, featBit
    mov  eax, [rcx+rbx*4]
    test g_cpu, eax
    jz   @F
    mov  edi, C_GREEN
@@: lea  rcx, featLbl
    mov  rsi, [rcx+rbx*8]
    TXT8P rsi, rc, edi, fSmall, DT_SINGLELINE OR DT_VCENTER OR DT_RIGHT
    sub  r12d, kk90
    dec  ebx
    jns  fl
    RESTORE_ALL 88h
    ret
paint_texts ENDP

paint PROC FRAME
    SAVE_ALL 108h
    mov  rcx, g_hwnd
    lea  rdx, [rsp+70h]
    call BeginPaint
    mov  [rsp+0C0h], rax
    mov  r12d, g_cw
    mov  r13d, g_ch
    cmp  r12d, 1
    jge  @F
    mov  r12d, 1
@@: cmp  r13d, 1
    jge  @F
    mov  r13d, 1
@@: cmp  r12d, g_bmpW
    jne  newbmp
    cmp  r13d, g_bmpH
    je   havebmp
newbmp:
    mov  rcx, [rsp+0C0h]
    mov  edx, r12d
    mov  r8d, r13d
    call CreateCompatibleBitmap
    mov  rbx, rax
    mov  rcx, g_memDC
    mov  rdx, rbx
    call SelectObject
    mov  rcx, g_memBmp
    test rcx, rcx
    jz   @F
    call DeleteObject
@@: mov  g_memBmp, rbx
    mov  g_bmpW, r12d
    mov  g_bmpH, r13d
havebmp:
    SETRC rc, 0, 0, r12d, r13d
    mov  rcx, g_memDC
    lea  rdx, rc
    mov  r8, g_bgBrush
    call FillRect
    mov  rcx, g_memDC
    lea  rdx, g_gfx
    call GdipCreateFromHDC
    mov  rcx, g_gfx
    mov  edx, 4
    call GdipSetSmoothingMode
    mov  rcx, g_gfx
    mov  edx, 4
    call GdipSetPixelOffsetMode
    call paint_shapes
    mov  rcx, g_gfx
    call GdipDeleteGraphics
    mov  rcx, g_memDC
    mov  edx, 1
    call SetBkMode
    call paint_texts
    mov  rcx, [rsp+0C0h]
    xor  edx, edx
    xor  r8d, r8d
    mov  r9d, r12d
    mov  QWORD PTR [rsp+32], r13
    mov  rax, g_memDC
    mov  [rsp+40], rax
    mov  QWORD PTR [rsp+48], 0
    mov  QWORD PTR [rsp+56], 0
    mov  QWORD PTR [rsp+64], 0CC0020h
    call BitBlt
    mov  rcx, g_hwnd
    lea  rdx, [rsp+70h]
    call EndPaint
    RESTORE_ALL 108h
    ret
paint ENDP

; eax = hit id for (ecx x, edx y)
hit_test PROC FRAME
    SAVE_ALL 28h
    mov  r12d, ecx
    mov  r13d, edx
    call theme_btn_rect
    mov  eax, tx
    cmp  r12d, eax
    jl   @F
    add  eax, tw
    cmp  r12d, eax
    jge  @F
    mov  eax, ty
    cmp  r13d, eax
    jl   @F
    add  eax, th
    cmp  r13d, eax
    jge  @F
    mov  eax, H_THEME
    jmp  done
@@: xor  ebx, ebx
tl: mov  ecx, ebx
    call tab_rect
    mov  eax, tx
    cmp  r12d, eax
    jl   tn
    add  eax, tw
    cmp  r12d, eax
    jge  tn
    mov  eax, ty
    cmp  r13d, eax
    jl   tn
    add  eax, th
    cmp  r13d, eax
    jge  tn
    lea  eax, [rbx+H_TAB0]
    jmp  done
tn: inc  ebx
    cmp  ebx, 2
    jb   tl
    cmp  g_mode, 0
    jne  chips
    mov  eax, L_dropX
    cmp  r12d, eax
    jl   chips
    add  eax, L_dropW
    cmp  r12d, eax
    jge  chips
    mov  eax, L_dropY
    cmp  r13d, eax
    jl   chips
    add  eax, L_dropH
    cmp  r13d, eax
    jge  chips
    mov  eax, H_DROP
    jmp  done
chips:
    mov  eax, L_chipY
    cmp  r13d, eax
    jl   list
    add  eax, L_chipH
    cmp  r13d, eax
    jge  list
    xor  ebx, ebx
cl1:lea  rcx, chipX
    mov  eax, [rcx+rbx*4]
    cmp  r12d, eax
    jl   cn
    lea  rcx, chipW
    add  eax, [rcx+rbx*4]
    cmp  r12d, eax
    jge  cn
    lea  eax, [rbx+H_CHIP]
    jmp  done
cn: inc  ebx
    cmp  ebx, NCHIP
    jb   cl1
    xor  ebx, ebx
bl1:test ebx, ebx
    jnz  @F
    cmp  g_mode, 0
    jne  bn
    cmp  g_hasFile, 0
    je   bn
@@: lea  rcx, btnX
    mov  eax, [rcx+rbx*4]
    cmp  r12d, eax
    jl   bn
    add  eax, L_chipH
    cmp  r12d, eax
    jge  bn
    lea  eax, [rbx+H_BTN]
    jmp  done
bn: inc  ebx
    cmp  ebx, NBTN
    jb   bl1
    jmp  none
list:
    mov  eax, L_listX
    cmp  r12d, eax
    jl   none
    add  eax, L_listW
    cmp  r12d, eax
    jge  none
    mov  eax, L_listY
    cmp  r13d, eax
    jl   none
    add  eax, L_listH
    cmp  r13d, eax
    jge  none
    ; right edge strip = scroll bar (when the list scrolls)
    mov  eax, L_listX
    add  eax, L_listW
    sub  eax, kk14
    cmp  r12d, eax
    jl   @F
    mov  eax, g_contentH
    cmp  eax, L_listH
    jle  @F
    mov  eax, H_SCROLL
    jmp  done
@@: mov  eax, r13d
    sub  eax, L_listY
    sub  eax, kk6
    add  eax, g_scroll
    js   none
    lea  rcx, rowTop
    xor  ebx, ebx
rf: cmp  ebx, g_visN
    jae  none
    cmp  eax, [rcx+rbx*4+4]
    jl   found
    inc  ebx
    jmp  rf
found:
    lea  eax, [rbx+H_ROW]
    jmp  done
none:
    xor  eax, eax
done:
    RESTORE_ALL 28h
    ret
hit_test ENDP

; ---------------- hashing ----------------
count_enabled PROC
    xor  eax, eax
    xor  ecx, ecx
    lea  rdx, ALGO_EN
@@: cmp  ecx, ALGO_COUNT
    jae  @F
    movzx r8d, BYTE PTR [rdx+rcx]
    add  eax, r8d
    inc  ecx
    jmp  @B
@@: ret
count_enabled ENDP

make_results PROC FRAME
    SAVE_ALL 28h
    lea  rbx, ALGO_TABLE
    lea  rsi, outArea
    lea  rdi, results
    xor  r12d, r12d
lp: cmp  r12d, ALGO_COUNT
    jae  fin
    lea  rax, ALGO_EN
    cmp  BYTE PTR [rax+r12], 0
    jne  @F
    mov  WORD PTR [rdi], 0
    jmp  nx
@@: mov  rcx, rbx
    mov  rdx, rsi
    mov  r8, rdi
    call hf_fmt
nx: add  rbx, SIZEOF ALGO
    add  rsi, OUTSLOT
    add  rdi, RESSLOT
    inc  r12d
    jmp  lp
fin:
    call apply_case
    RESTORE_ALL 28h
    ret
make_results ENDP

clear_results PROC
    lea  rcx, results
    mov  edx, MAXALGO
@@: mov  WORD PTR [rcx], 0
    add  rcx, RESSLOT
    dec  edx
    jnz  @B
    ret
clear_results ENDP

fmt_size PROC FRAME
    SAVE_ALL 38h
    mov  rbx, rcx
    mov  rsi, rdx
    mov  ecx, 30
    lea  rdi, s_GB
    cmp  rsi, 40000000h
    jae  scaled
    mov  ecx, 20
    lea  rdi, s_MB
    cmp  rsi, 100000h
    jae  scaled
    mov  ecx, 10
    lea  rdi, s_KB
    cmp  rsi, 400h
    jae  scaled
    mov  rcx, rbx
    lea  rdx, s_bytesfmt
    mov  r8, rsi
    call wsprintfA
    jmp  fin
scaled:
    mov  r8, rsi
    shr  r8, cl
    mov  rax, 1
    shl  rax, cl
    dec  rax
    and  rax, rsi
    imul rax, rax, 100
    shr  rax, cl
    mov  r9, rax
    mov  [rsp+32], rdi
    mov  rcx, rbx
    lea  rdx, s_sizefmt
    call wsprintfA
fin:
    RESTORE_ALL 38h
    ret
fmt_size ENDP

format_info PROC FRAME
    SAVE_ALL 58h
    lea  rcx, [rsp+50h]
    call QueryPerformanceCounter
    mov  rax, [rsp+50h]
    sub  rax, g_t0
    mov  rcx, 1000000
    mul  rcx
    div  g_qpf
    mov  rbx, rax
    test rbx, rbx
    jnz  @F
    inc  rbx
@@: lea  rcx, size8
    mov  rdx, g_total
    call fmt_size
    mov  rax, g_total
    mov  rcx, 15625
    mul  rcx
    mov  rcx, 16384
    div  rcx
    xor  edx, edx
    div  rbx
    mov  r9, rax
    mov  rax, rbx
    xor  edx, edx
    mov  rcx, 1000000
    div  rcx
    mov  [rsp+32], rax
    mov  rax, rdx
    xor  edx, edx
    mov  rcx, 1000
    div  rcx
    mov  [rsp+40], rax
    mov  [rsp+48h], r9
    call count_enabled
    mov  [rsp+48], rax
    mov  r9, [rsp+48h]
    lea  rcx, tmp8
    lea  rdx, s_infofmt
    lea  r8, size8
    call wsprintfA
    lea  rcx, tmp8
    lea  rdx, g_info
    mov  r8d, 256
    call u2w
    RESTORE_ALL 58h
    ret
format_info ENDP

; DWORD WINAPI worker(LPVOID generation)
worker PROC FRAME
    SAVE_ALL 28h
    mov  r15, rcx
    mov  rcx, g_hFile
    lea  rdx, ctxArea
    lea  r8, g_done
    lea  r9, g_cancel
    call hf_hash_handle
    mov  ebx, eax
    mov  rcx, g_hFile
    call CloseHandle
    cmp  ebx, 1
    jne  notok
    lea  rcx, ctxArea
    lea  rdx, outArea
    call hf_end
    call make_results
    call format_info
    jmp  post
notok:
    cmp  ebx, 0
    je   fin                            ; cancelled: nobody waits for a message
    mov  g_ioErr, 1
    call clear_results
post:
    mov  g_busy, 0
    mov  rcx, g_hwnd
    mov  edx, WM_HF_DONE
    mov  r8, r15
    xor  r9d, r9d
    call PostMessageW
fin:
    xor  eax, eax
    RESTORE_ALL 28h
    ret
worker ENDP

stop_worker PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rcx, g_hThread
    test rcx, rcx
    jz   fin
    mov  g_cancel, 1
    mov  edx, -1
    call WaitForSingleObject
    mov  rcx, g_hThread
    call CloseHandle
    mov  g_hThread, 0
    mov  g_busy, 0
    mov  rcx, g_hwnd
    mov  edx, TIMER_PROG
    call KillTimer
fin:
    add  rsp, 40
    ret
stop_worker ENDP

set_toast PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    lea  rdx, g_toast
    mov  r8d, 256
    call u2w
    mov  g_toastOn, 1
    mov  rcx, g_hwnd
    mov  edx, TIMER_TOAST
    mov  r8d, 2400
    xor  r9d, r9d
    call SetTimer
    call invalidate
    add  rsp, 40
    ret
set_toast ENDP

; start hashing g_path (already set)
run_file PROC FRAME
    SAVE_ALL 48h
    call stop_worker
    lea  rcx, g_path
    mov  edx, 80000000h
    mov  r8d, 3
    xor  r9d, r9d
    mov  QWORD PTR [rsp+32], 3
    mov  QWORD PTR [rsp+40], 08000000h
    mov  QWORD PTR [rsp+48], 0
    call CreateFileW
    cmp  rax, -1
    jne  opened
    mov  g_hasFile, 0
    call clear_results
    lea  rcx, s_openErr
    call set_toast
    jmp  fin
opened:
    mov  g_hFile, rax
    mov  rcx, rax
    lea  rdx, g_total
    call GetFileSizeEx
    ; slow-by-design KDF rows (AF_HEAVY) are pointless and can't be cancelled on big files
    cmp  g_total, 100000h
    jbe  heavy_ok
    xor  ebx, ebx
    xor  esi, esi
hv: cmp  ebx, ALGO_COUNT
    jae  hv_done
    lea  rcx, ALGO_EN
    cmp  BYTE PTR [rcx+rbx], 0
    je   hv_next
    mov  eax, ebx
    imul eax, SIZEOF ALGO
    lea  rdx, ALGO_TABLE
    test [rdx+rax].ALGO.aflags, AF_HEAVY
    jz   hv_next
    mov  BYTE PTR [rcx+rbx], 0
    inc  esi
hv_next:
    inc  ebx
    jmp  hv
hv_done:
    test esi, esi
    jz   heavy_ok
    call do_layout
    lea  rcx, s_heavySkip
    call set_toast
heavy_ok:
    mov  g_done, 0
    mov  g_cancel, 0
    mov  g_ioErr, 0
    mov  g_busy, 1
    mov  g_hasFile, 1
    ; threads used by the engine (for the status line)
    mov  ecx, 0FFFFh
    call GetActiveProcessorCount
    mov  ebx, eax
    call count_enabled
    cmp  ebx, eax
    jbe  @F
    mov  ebx, eax
@@: cmp  ebx, 1
    jge  @F
    mov  ebx, 1
@@: cmp  ebx, 64
    jbe  @F
    mov  ebx, 64
@@: mov  g_nThreads, ebx
    lea  rcx, g_t0
    call QueryPerformanceCounter
    inc  g_gen
    xor  ecx, ecx
    xor  edx, edx
    lea  r8, worker
    mov  r9, g_gen
    mov  QWORD PTR [rsp+32], 0
    mov  QWORD PTR [rsp+40], 0
    call CreateThread
    mov  g_hThread, rax
    mov  rcx, g_hwnd
    mov  edx, TIMER_PROG
    mov  r8d, 60
    xor  r9d, r9d
    call SetTimer
    call invalidate
fin:
    RESTORE_ALL 48h
    ret
run_file ENDP

; start_file(rcx wide path)
start_file PROC FRAME
    SAVE_ALL 28h
    mov  rsi, rcx
    call stop_worker
    lea  rdi, g_path
    mov  rbx, rdi
    mov  ecx, 1023
cp: mov  ax, [rsi]
    mov  [rdi], ax
    test ax, ax
    jz   cpd
    add  rsi, 2
    add  rdi, 2
    cmp  ax, '\'
    je   sep
    cmp  ax, '/'
    jne  nsep
sep:
    mov  rbx, rdi
nsep:
    dec  ecx
    jnz  cp
    mov  WORD PTR [rdi], 0
cpd:
    mov  g_fileName, rbx
    call run_file
    RESTORE_ALL 28h
    ret
start_file ENDP

open_dialog PROC FRAME
    SAVE_ALL 118h
    cmp  g_busy, 0
    jne  fin
    lea  rdi, [rsp+70h]
    xor  eax, eax
    mov  ecx, 152
    rep  stosb
    mov  DWORD PTR [rsp+70h], 152
    mov  rax, g_hwnd
    mov  [rsp+70h+8], rax
    lea  rax, g_tmpPath
    mov  WORD PTR [rax], 0
    mov  [rsp+70h+48], rax
    mov  DWORD PTR [rsp+70h+56], 1024
    mov  DWORD PTR [rsp+70h+96], 81808h
    lea  rcx, [rsp+70h]
    call GetOpenFileNameW
    test eax, eax
    jz   fin
    cmp  g_mode, 0
    je   @F
    xor  ecx, ecx
    call set_mode
@@: lea  rcx, g_tmpPath
    call start_file
fin:
    RESTORE_ALL 118h
    ret
open_dialog ENDP

hash_text PROC FRAME
    SAVE_ALL 48h
    call stop_worker
    mov  rcx, g_hEdit
    call GetWindowTextLengthW
    mov  ebx, eax
    call GetProcessHeap
    mov  r12, rax
    mov  rcx, r12
    xor  edx, edx
    lea  r8d, [rbx*2+2]
    call HeapAlloc
    mov  rsi, rax
    mov  rcx, r12
    xor  edx, edx
    lea  r8d, [rbx+rbx*2+4]
    call HeapAlloc
    mov  rdi, rax
    mov  rcx, g_hEdit
    mov  rdx, rsi
    lea  r8d, [rbx+1]
    call GetWindowTextW
    xor  r13d, r13d
    test ebx, ebx
    jz   hashit
    mov  ecx, 65001
    xor  edx, edx
    mov  r8, rsi
    mov  r9d, ebx
    mov  [rsp+32], rdi
    lea  eax, [rbx+rbx*2+4]
    mov  QWORD PTR [rsp+40], rax
    mov  QWORD PTR [rsp+48], 0
    mov  QWORD PTR [rsp+56], 0
    call WideCharToMultiByte
    mov  r13d, eax
hashit:
    lea  rcx, ctxArea
    call hf_begin
    lea  rcx, ctxArea
    mov  rdx, rdi
    mov  r8, r13
    call hf_feed
    lea  rcx, ctxArea
    lea  rdx, outArea
    call hf_end
    call make_results
    mov  rcx, r12
    xor  edx, edx
    mov  r8, rsi
    call HeapFree
    mov  rcx, r12
    xor  edx, edx
    mov  r8, rdi
    call HeapFree
    mov  g_hasFile, 0
    call update_search
    call invalidate
    RESTORE_ALL 48h
    ret
hash_text ENDP

set_mode PROC FRAME
    SAVE_ALL 28h
    cmp  ecx, g_mode
    je   fin
    mov  g_mode, ecx
    mov  ebx, ecx
    call stop_worker
    call clear_results
    mov  g_hasFile, 0
    test ebx, ebx
    jz   tofile
    mov  rcx, g_hEdit
    mov  edx, 5
    call ShowWindow
    mov  rcx, g_hEdit
    call SetFocus
    call hash_text
    jmp  done
tofile:
    mov  rcx, g_hEdit
    xor  edx, edx
    call ShowWindow
    mov  rcx, g_hwnd
    call SetFocus
done:
    call update_search
    call invalidate
fin:
    RESTORE_ALL 28h
    ret
set_mode ENDP

; put UTF-8 text (rcx) on the clipboard as Unicode
clip_text8 PROC FRAME
    SAVE_ALL 48h
    mov  rsi, rcx
    mov  rcx, rsi
    call lstrlenA
    lea  ebx, [rax+1]
    lea  edx, [rbx*2]
    mov  ecx, 2
    call GlobalAlloc
    test rax, rax
    jz   fin
    mov  r12, rax
    mov  rcx, rax
    call GlobalLock
    mov  [rsp+32], rax
    mov  [rsp+40], rbx
    mov  ecx, 65001
    xor  edx, edx
    mov  r8, rsi
    mov  r9d, -1
    call MultiByteToWideChar
    mov  rcx, r12
    call GlobalUnlock
    mov  rcx, g_hwnd
    call OpenClipboard
    test eax, eax
    jz   fin
    call EmptyClipboard
    mov  ecx, 13
    mov  rdx, r12
    call SetClipboardData
    call CloseClipboard
fin:
    RESTORE_ALL 48h
    ret
clip_text8 ENDP

; copy one result (ecx = algorithm index)
copy_result PROC FRAME
    SAVE_ALL 48h
    cmp  g_busy, 0
    jne  fin
    mov  r14d, ecx
    imul ecx, RESSLOT
    lea  rsi, results
    add  rsi, rcx
    cmp  WORD PTR [rsi], 0
    je   fin
    mov  rcx, rsi
    lea  rdx, tmp8
    mov  r8d, 1000
    call w2u
    lea  rcx, tmp8
    call clip_text8
    mov  eax, r14d
    imul eax, SIZEOF ALGO
    lea  rcx, ALGO_TABLE
    mov  r8, [rcx+rax].ALGO.aname
    lea  rcx, tmp8
    lea  rdx, s_copied
    call wsprintfA
    lea  rcx, tmp8
    call set_toast
fin:
    RESTORE_ALL 48h
    ret
copy_result ENDP

; copy "name  hash" lines of every enabled row with a result
copy_all PROC FRAME
    SAVE_ALL 448h                       ; hex utf8 @40h (600)
    cmp  g_busy, 0
    jne  fin
    call GetProcessHeap
    mov  r12, rax
    mov  rcx, rax
    xor  edx, edx
    mov  r8d, MAXALGO*300
    call HeapAlloc
    test rax, rax
    jz   fin
    mov  r13, rax
    mov  rdi, rax                       ; write cursor
    mov  BYTE PTR [rdi], 0
    xor  ebx, ebx
    xor  r15d, r15d
lp: cmp  ebx, ALGO_COUNT
    jae  done
    lea  rax, ALGO_EN
    cmp  BYTE PTR [rax+rbx], 0
    je   nx
    mov  eax, ebx
    imul eax, RESSLOT
    lea  rcx, results
    add  rcx, rax
    cmp  WORD PTR [rcx], 0
    je   nx
    lea  rdx, [rsp+40h]
    mov  r8d, 600
    call w2u
    mov  eax, ebx
    imul eax, SIZEOF ALGO
    lea  rcx, ALGO_TABLE
    mov  r8, [rcx+rax].ALGO.aname
    mov  rcx, rdi
    lea  rdx, s_lineFmt
    lea  r9, [rsp+40h]
    call wsprintfA
    add  rdi, rax
    inc  r15d
nx: inc  ebx
    jmp  lp
done:
    test r15d, r15d
    jz   free
    mov  rcx, r13
    call clip_text8
    lea  rcx, tmp8
    lea  rdx, s_copiedAll
    mov  r8d, r15d
    call wsprintfA
    lea  rcx, tmp8
    call set_toast
free:
    mov  rcx, r12
    xor  edx, edx
    mov  r8, r13
    call HeapFree
fin:
    RESTORE_ALL 448h
    ret
copy_all ENDP

; set ALGO_EN of every visible row to cl
set_visible PROC
    lea  r8, vis
    lea  r9, ALGO_EN
    xor  edx, edx
sv_lp:
    cmp  edx, g_visN
    jae  sv_done
    mov  eax, [r8+rdx*4]
    test cl, cl
    jz   sv_set
    mov  r10d, eax                      ; enabling: skip slow-by-design rows
    imul r10d, SIZEOF ALGO
    lea  r11, ALGO_TABLE
    test [r11+r10].ALGO.aflags, AF_HEAVY
    jnz  sv_next
sv_set:
    mov  [r9+rax], cl
sv_next:
    inc  edx
    jmp  sv_lp
sv_done:
    ret
set_visible ENDP

; selection changed: refresh labels / rows; recompute text mode
selection_changed PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    call do_layout
    cmp  g_mode, 1
    jne  @F
    call hash_text
@@: call invalidate
    add  rsp, 40
    ret
selection_changed ENDP

; read the search box, decide name filter vs. hash verification, find matches
update_search PROC FRAME
    SAVE_ALL 28h
    mov  rcx, g_hSearch
    lea  rdx, g_srchW
    mov  r8d, 290
    call GetWindowTextW
    ; trim: drop leading/trailing spaces
    lea  rsi, g_srchW
@@: cmp  WORD PTR [rsi], ' '
    jne  @F
    add  rsi, 2
    jmp  @B
@@: lea  rdi, g_srchW
    xor  ecx, ecx
cpy:mov  ax, [rsi+rcx*2]
    mov  [rdi+rcx*2], ax
    test ax, ax
    jz   cpd
    inc  ecx
    jmp  cpy
cpd:test ecx, ecx
    jz   tr_done
@@: dec  ecx
    cmp  WORD PTR [rdi+rcx*2], ' '
    jne  tr_done
    mov  WORD PTR [rdi+rcx*2], 0
    test ecx, ecx
    jnz  @B
tr_done:
    lea  rcx, g_srchW
    call lstrlenW
    mov  ebx, eax
    mov  g_smode, 0
    mov  g_matchN, 0
    lea  rcx, srch8
    mov  BYTE PTR [rcx], 0
    test ebx, ebx
    jz   fin
    ; all hex and >= 8 chars -> verification
    cmp  ebx, 8
    jb   byname
    xor  ecx, ecx
hx: cmp  ecx, ebx
    jae  verify
    movzx eax, WORD PTR [rdi+rcx*2]
    cmp  eax, '0'
    jb   byname
    cmp  eax, '9'
    jbe  hok
    or   eax, 20h
    cmp  eax, 'a'
    jb   byname
    cmp  eax, 'f'
    ja   byname
hok:inc  ecx
    jmp  hx
verify:
    mov  g_smode, 2
    xor  r12d, r12d
vl: cmp  r12d, ALGO_COUNT
    jae  fin
    mov  eax, r12d
    imul eax, RESSLOT
    lea  rcx, results
    add  rcx, rax
    cmp  WORD PTR [rcx], 0
    je   vn
    lea  rdx, g_srchW
    call lstrcmpiW
    test eax, eax
    jnz  vn
    cmp  g_matchN, 0
    jne  @F
    mov  g_matchIdx, r12d
@@: inc  g_matchN
vn: inc  r12d
    jmp  vl
byname:
    mov  g_smode, 1
    lea  rcx, g_srchW
    lea  rdx, srch8
    mov  r8d, 590
    call w2u
fin:
    call build_rows
    RESTORE_ALL 28h
    ret
update_search ENDP

; ---------------- settings ----------------
cfg_path PROC FRAME
    SAVE_ALL 28h
    lea  rcx, wTmp
    mov  WORD PTR [rcx], 0
    lea  rcx, s_appdata
    lea  rdx, wTmp
    mov  r8d, 16
    call u2w
    lea  rcx, wTmp
    lea  rdx, g_cfgPath
    mov  r8d, 520
    call GetEnvironmentVariableW
    test eax, eax
    jz   fail
    lea  rcx, s_cfgdir
    lea  rdx, wTmp
    mov  r8d, 64
    call u2w
    lea  rcx, g_cfgPath
    lea  rdx, wTmp
    call lstrcatW
    lea  rcx, g_cfgPath
    xor  edx, edx
    call CreateDirectoryW
    lea  rcx, s_cfgfile
    lea  rdx, wTmp
    mov  r8d, 64
    call u2w
    lea  rcx, g_cfgPath
    lea  rdx, wTmp
    call lstrcatW
    mov  eax, 1
    jmp  fin
fail:
    lea  rcx, g_cfgPath
    mov  WORD PTR [rcx], 0
    xor  eax, eax
fin:
    RESTORE_ALL 28h
    ret
cfg_path ENDP

; enable the algorithm named rcx (UTF-8, NUL terminated)
enable_name PROC FRAME
    SAVE_ALL 28h
    mov  rsi, rcx
    xor  ebx, ebx
lp: cmp  ebx, ALGO_COUNT
    jae  fin
    mov  eax, ebx
    imul eax, SIZEOF ALGO
    lea  rcx, ALGO_TABLE
    mov  rcx, [rcx+rax].ALGO.aname
    mov  rdx, rsi
    call lstrcmpA
    test eax, eax
    jnz  @F
    lea  rcx, ALGO_EN
    mov  BYTE PTR [rcx+rbx], 1
    jmp  fin
@@: inc  ebx
    jmp  lp
fin:
    RESTORE_ALL 28h
    ret
enable_name ENDP

load_settings PROC FRAME
    SAVE_ALL 48h
    ; start with nothing selected
    lea  rdi, ALGO_EN
    xor  eax, eax
    mov  ecx, MAXALGO
    rep  stosb
    call cfg_path
    test eax, eax
    jz   defaults
    lea  rcx, g_cfgPath
    mov  edx, 80000000h
    mov  r8d, 1
    xor  r9d, r9d
    mov  QWORD PTR [rsp+32], 3
    mov  QWORD PTR [rsp+40], 0
    mov  QWORD PTR [rsp+48], 0
    call CreateFileW
    cmp  rax, -1
    je   defaults
    mov  r12, rax
    call GetProcessHeap
    mov  r13, rax
    mov  rcx, rax
    xor  edx, edx
    mov  r8d, 65536+1
    call HeapAlloc
    mov  rsi, rax
    mov  rcx, r12
    mov  rdx, rsi
    mov  r8d, 65536
    lea  r9, [rsp+40h]
    mov  QWORD PTR [rsp+32], 0
    call ReadFile
    mov  rcx, r12
    call CloseHandle
    mov  eax, DWORD PTR [rsp+40h]
    mov  BYTE PTR [rsi+rax], 0
    ; parse lines
    mov  rdi, rsi                       ; line start
    mov  rbx, rsi
pl: mov  al, [rbx]
    cmp  al, 13
    je   eol
    cmp  al, 10
    je   eol
    test al, al
    jz   eol
    inc  rbx
    jmp  pl
eol:mov  r14b, al
    mov  BYTE PTR [rbx], 0
    cmp  rbx, rdi
    je   eol_done
    cmp  BYTE PTR [rdi], '#'            ; "#theme=light" / "#theme=dark"
    jne  nameln
    cmp  BYTE PTR [rdi+1], 'u'          ; "#upper"
    jne  @F
    mov  g_upper, 1
    jmp  eol_done
@@: cmp  BYTE PTR [rdi+7], 'l'
    jne  notl
    mov  g_themePref, 1
notl:
    cmp  BYTE PTR [rdi+7], 'd'
    jne  @F
    mov  g_themePref, 2
    jmp  @F
nameln:
    mov  rcx, rdi
    call enable_name
@@:
eol_done:
    test r14b, r14b
    jz   pdone
    inc  rbx
    mov  rdi, rbx
    jmp  pl
pdone:
    mov  rcx, r13
    xor  edx, edx
    mov  r8, rsi
    call HeapFree
    jmp  fin
defaults:
    lea  rsi, defSel
@@: mov  rcx, [rsi]
    test rcx, rcx
    jz   fin
    call enable_name
    add  rsi, 8
    jmp  @B
fin:
    RESTORE_ALL 48h
    ret
load_settings ENDP

save_settings PROC FRAME
    SAVE_ALL 48h
    lea  rcx, g_cfgPath
    cmp  WORD PTR [rcx], 0
    je   fin
    mov  edx, 40000000h                 ; GENERIC_WRITE
    xor  r8d, r8d
    xor  r9d, r9d
    mov  QWORD PTR [rsp+32], 2          ; CREATE_ALWAYS
    mov  QWORD PTR [rsp+40], 80h
    mov  QWORD PTR [rsp+48], 0
    call CreateFileW
    cmp  rax, -1
    je   fin
    mov  r12, rax
    mov  eax, g_themePref
    test eax, eax
    jz   notheme
    lea  rsi, s_thLight
    lea  rcx, s_thDark
    cmp  eax, 2
    cmove rsi, rcx
    mov  rcx, rsi
    call lstrlenA
    mov  rcx, r12
    mov  rdx, rsi
    mov  r8d, eax
    lea  r9, [rsp+40h]
    mov  QWORD PTR [rsp+32], 0
    call WriteFile
notheme:
    cmp  g_upper, 0
    je   @F
    mov  rcx, r12
    lea  rdx, s_upperLn
    mov  r8d, 8
    lea  r9, [rsp+40h]
    mov  QWORD PTR [rsp+32], 0
    call WriteFile
@@: xor  ebx, ebx
lp: cmp  ebx, ALGO_COUNT
    jae  done
    lea  rax, ALGO_EN
    cmp  BYTE PTR [rax+rbx], 0
    je   nx
    mov  eax, ebx
    imul eax, SIZEOF ALGO
    lea  rcx, ALGO_TABLE
    mov  rsi, [rcx+rax].ALGO.aname
    mov  rcx, rsi
    call lstrlenA
    mov  rcx, r12
    mov  rdx, rsi
    mov  r8d, eax
    lea  r9, [rsp+40h]
    mov  QWORD PTR [rsp+32], 0
    call WriteFile
    mov  WORD PTR [rsp+44h], 0A0Dh
    mov  rcx, r12
    lea  rdx, [rsp+44h]
    mov  r8d, 2
    lea  r9, [rsp+40h]
    mov  QWORD PTR [rsp+32], 0
    call WriteFile
nx: inc  ebx
    jmp  lp
done:
    mov  rcx, r12
    call CloseHandle
fin:
    RESTORE_ALL 48h
    ret
save_settings ENDP

; cancel the running file job
cancel_job PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    call stop_worker
    mov  g_hasFile, 0
    call clear_results
    call update_search
    lea  rcx, s_cancelled
    call set_toast
    add  rsp, 40
    ret
cancel_job ENDP

; rewrite every hex result in the selected case (text digests are left alone)
apply_case PROC
    lea  r8, ALGO_TABLE
    lea  r9, results
    xor  ecx, ecx
ac_row:
    cmp  ecx, ALGO_COUNT
    jae  ac_done
    test [r8].ALGO.aflags, AF_TEXT
    jnz  ac_next
    mov  rdx, r9
ac_ch:
    movzx eax, WORD PTR [rdx]
    test eax, eax
    jz   ac_next
    cmp  g_upper, 0
    je   ac_lower
    cmp  eax, 'a'
    jb   ac_adv
    cmp  eax, 'f'
    ja   ac_adv
    sub  eax, 20h
    jmp  ac_store
ac_lower:
    cmp  eax, 'A'
    jb   ac_adv
    cmp  eax, 'F'
    ja   ac_adv
    add  eax, 20h
ac_store:
    mov  [rdx], ax
ac_adv:
    add  rdx, 2
    jmp  ac_ch
ac_next:
    add  r8, SIZEOF ALGO
    add  r9, RESSLOT
    inc  ecx
    jmp  ac_row
ac_done:
    ret
apply_case ENDP

; ---------------- theme ----------------
; copy the active palette, rebuild brushes, recolor DWM caption and child controls
apply_theme PROC FRAME
    SAVE_ALL 48h
    lea  rsi, theme_dark
    lea  rax, theme_light
    cmp  g_light, 0
    cmovne rsi, rax
    lea  rdi, THEME_CUR
    mov  ecx, THEME_N
    rep  movsd
    mov  rcx, g_bgBrush
    test rcx, rcx
    jz   @F
    call DeleteObject
@@: mov  ecx, T_bg
    call CreateSolidBrush
    mov  g_bgBrush, rax
    mov  rcx, g_edBrush
    test rcx, rcx
    jz   @F
    call DeleteObject
@@: mov  ecx, T_editBg
    call CreateSolidBrush
    mov  g_edBrush, rax
    mov  rcx, g_hwnd
    test rcx, rcx
    jz   fin
    mov  edx, 20                        ; DWMWA_USE_IMMERSIVE_DARK_MODE
    lea  r8, T_dark
    mov  r9d, 4
    call DwmSetWindowAttribute
    mov  rcx, g_hwnd
    mov  edx, 35                        ; DWMWA_CAPTION_COLOR
    lea  r8, T_caption
    mov  r9d, 4
    call DwmSetWindowAttribute
    mov  rcx, g_hwnd
    mov  edx, 36                        ; DWMWA_TEXT_COLOR
    lea  r8, T_capText
    mov  r9d, 4
    call DwmSetWindowAttribute
    lea  rbx, wTheme
    lea  rax, wThemeL
    cmp  g_light, 0
    cmovne rbx, rax
    mov  rcx, g_hEdit
    mov  rdx, rbx
    xor  r8d, r8d
    call SetWindowTheme
    mov  rcx, g_hSearch
    mov  rdx, rbx
    xor  r8d, r8d
    call SetWindowTheme
    mov  rcx, g_hEdit
    xor  edx, edx
    mov  r8d, 1
    call InvalidateRect
    mov  rcx, g_hSearch
    xor  edx, edx
    mov  r8d, 1
    call InvalidateRect
    call invalidate
fin:
    RESTORE_ALL 48h
    ret
apply_theme ENDP

; choose light/dark from the preference (0 = ask Windows) and apply it
theme_resolve PROC FRAME
    SAVE_ALL 448h                       ; key @50h (512), value @250h (128)
    mov  eax, g_themePref
    cmp  eax, 1
    je   th_lt
    cmp  eax, 2
    je   th_dk
    lea  rcx, s_regKey
    lea  rdx, [rsp+50h]
    mov  r8d, 256
    call u2w
    lea  rcx, s_regVal
    lea  rdx, [rsp+250h]
    mov  r8d, 64
    call u2w
    mov  DWORD PTR [rsp+40h], 0         ; data (default: dark)
    mov  DWORD PTR [rsp+44h], 4         ; cb
    mov  rcx, 0FFFFFFFF80000001h        ; HKEY_CURRENT_USER
    lea  rdx, [rsp+50h]
    lea  r8, [rsp+250h]
    mov  r9d, 10h                       ; RRF_RT_REG_DWORD
    mov  QWORD PTR [rsp+32], 0
    lea  rax, [rsp+40h]
    mov  [rsp+40], rax
    lea  rax, [rsp+44h]
    mov  [rsp+48], rax
    call RegGetValueW
    test eax, eax
    jnz  th_dk
    cmp  DWORD PTR [rsp+40h], 0
    jne  th_lt
th_dk: mov  g_light, 0
    jmp  ap
th_lt: mov  g_light, 1
ap: call apply_theme
    RESTORE_ALL 448h
    ret
theme_resolve ENDP

; ---------------- window procedure ----------------
; create a child EDIT: rcx = style -> rax hwnd
make_edit PROC FRAME
    SAVE_ALL 68h
    mov  r9, rcx
    xor  ecx, ecx
    lea  rdx, wEdit
    xor  r8d, r8d
    mov  QWORD PTR [rsp+32], 0
    mov  QWORD PTR [rsp+40], 0
    mov  QWORD PTR [rsp+48], 10
    mov  QWORD PTR [rsp+56], 10
    mov  rax, g_hwnd
    mov  [rsp+64], rax
    mov  QWORD PTR [rsp+72], 100
    mov  rax, g_hInst
    mov  [rsp+80], rax
    mov  QWORD PTR [rsp+88], 0
    call CreateWindowExW
    mov  rbx, rax
    mov  rcx, rax
    lea  rdx, wTheme
    xor  r8d, r8d
    call SetWindowTheme
    mov  rax, rbx
    RESTORE_ALL 68h
    ret
make_edit ENDP

WndProc PROC FRAME
    SAVE_ALL 0A8h
    mov  r12, rcx
    mov  r13d, edx
    mov  r14, r8
    mov  r15, r9

    cmp  r13d, WM_PAINT
    je   m_paint
    cmp  r13d, WM_MOUSEMOVE
    je   m_move
    cmp  r13d, WM_SETCURSOR
    je   m_cursor
    cmp  r13d, WM_ERASEBKGND
    je   m_erase
    cmp  r13d, WM_HF_DONE
    je   m_done
    cmp  r13d, WM_SIZE
    je   m_size
    cmp  r13d, WM_LBUTTONDOWN
    je   m_click
    cmp  r13d, WM_MOUSEWHEEL
    je   m_wheel
    cmp  r13d, WM_MOUSELEAVE
    je   m_leave
    cmp  r13d, WM_CTLCOLOREDIT
    je   m_ctlcolor
    cmp  r13d, WM_COMMAND
    je   m_command
    cmp  r13d, WM_TIMER
    je   m_timer
    cmp  r13d, WM_DROPFILES
    je   m_drop
    cmp  r13d, WM_GETMINMAXINFO
    je   m_minmax
    cmp  r13d, WM_DPICHANGED
    je   m_dpi
    cmp  r13d, WM_CREATE
    je   m_create
    cmp  r13d, WM_LBUTTONUP
    je   m_lup
    cmp  r13d, WM_KEYDOWN
    je   m_key
    cmp  r13d, WM_SETTINGCHANGE
    jne  @F
    cmp  g_themePref, 0                 ; following Windows: re-read the app theme
    jne  default
    call theme_resolve
    jmp  default
@@:
    cmp  r13d, WM_DESTROY
    je   m_destroy
default:
    mov  rcx, r12
    mov  edx, r13d
    mov  r8, r14
    mov  r9, r15
    call DefWindowProcW
    jmp  ret_rax

m_create:
    mov  g_hwnd, r12
    mov  rcx, r12
    call GetDpiForWindow
    test eax, eax
    jz   @F
    mov  g_dpi, eax
@@: xor  ecx, ecx
    call CreateCompatibleDC
    mov  g_memDC, rax
    call create_fonts
    mov  DWORD PTR [rsp+70h], 2
    mov  rcx, r12
    mov  edx, 33
    lea  r8, [rsp+70h]
    mov  r9d, 4
    call DwmSetWindowAttribute
    ; text input (multi-line)
    mov  ecx, 40201144h                 ; WS_CHILD|WS_VSCROLL|ES_MULTILINE|ES_AUTOVSCROLL|ES_NOHIDESEL|ES_WANTRETURN
    call make_edit
    mov  g_hEdit, rax
    mov  rcx, rax
    mov  edx, 0C5h                      ; EM_SETLIMITTEXT
    xor  r8d, r8d
    xor  r9d, r9d
    call SendMessageW
    ; search box (single line)
    mov  ecx, 50000080h                 ; WS_CHILD|WS_VISIBLE|ES_AUTOHSCROLL
    call make_edit
    mov  g_hSearch, rax
    lea  rcx, s_cue
    lea  rdx, wTmp
    mov  r8d, 280
    call u2w
    mov  rcx, g_hSearch
    mov  edx, 1501h                     ; EM_SETCUEBANNER
    mov  r8d, 1
    lea  r9, wTmp
    call SendMessageW
    call set_edit_fonts
    call apply_theme
    mov  rcx, r12
    mov  edx, 1
    call DragAcceptFiles
    xor  eax, eax
    jmp  ret_rax

m_size:
    movzx eax, r15w
    mov  g_cw, eax
    mov  rax, r15
    shr  rax, 16
    movzx eax, ax
    mov  g_ch, eax
    call do_layout
    call invalidate
    xor  eax, eax
    jmp  ret_rax

m_minmax:
    mov  rcx, r12
    call GetDpiForWindow
    test eax, eax
    jnz  @F
    mov  eax, g_dpi
@@: mov  ebx, eax
    imul eax, ebx, 980
    xor  edx, edx
    mov  ecx, 96
    div  ecx
    mov  DWORD PTR [r15+24], eax
    imul eax, ebx, 660
    xor  edx, edx
    mov  ecx, 96
    div  ecx
    mov  DWORD PTR [r15+28], eax
    xor  eax, eax
    jmp  ret_rax

m_dpi:
    movzx eax, r14w
    mov  g_dpi, eax
    call create_fonts
    call set_edit_fonts
    mov  rcx, r12
    xor  edx, edx
    mov  r8d, DWORD PTR [r15]
    mov  r9d, DWORD PTR [r15+4]
    mov  eax, DWORD PTR [r15+8]
    sub  eax, r8d
    mov  QWORD PTR [rsp+32], rax
    mov  eax, DWORD PTR [r15+12]
    sub  eax, r9d
    mov  QWORD PTR [rsp+40], rax
    mov  QWORD PTR [rsp+48], 14h
    call SetWindowPos
    call do_layout
    call invalidate
    xor  eax, eax
    jmp  ret_rax

m_paint:
    call paint
    xor  eax, eax
    jmp  ret_rax

m_erase:
    mov  eax, 1
    jmp  ret_rax

m_ctlcolor:
    mov  rcx, r14
    mov  edx, T_editText
    call SetTextColor
    mov  rcx, r14
    mov  edx, T_editBg
    call SetBkColor
    mov  rax, g_edBrush
    jmp  ret_rax

m_command:
    mov  rax, r14
    shr  rax, 16
    cmp  ax, 300h                       ; EN_CHANGE
    je   en_change
    cmp  ax, 100h                       ; EN_SETFOCUS
    je   en_focus
    cmp  ax, 200h                       ; EN_KILLFOCUS
    je   en_focus
    jmp  default
en_focus:
    call invalidate
    xor  eax, eax
    jmp  ret_rax
en_change:
    cmp  r15, g_hEdit
    jne  @F
    call hash_text
    xor  eax, eax
    jmp  ret_rax
@@: cmp  r15, g_hSearch
    jne  default
    call update_search
    cmp  g_smode, 2
    jne  @F
    cmp  g_matchN, 0                    ; bring the first match into view
    je   @F
    xor  ebx, ebx
fm: cmp  ebx, g_visN
    jae  @F
    lea  rcx, vis
    mov  eax, [rcx+rbx*4]
    cmp  eax, g_matchIdx
    je   fmf
    inc  ebx
    jmp  fm
fmf:lea  rcx, rowTop
    mov  eax, [rcx+rbx*4]
    sub  eax, kk8
    mov  g_scroll, eax
    call clamp_scroll
@@: call invalidate
    xor  eax, eax
    jmp  ret_rax

m_move:
    cmp  g_drag, 0
    je   mv_normal
drag_update:                            ; scroll follows the thumb
    call thumb_rect
    test eax, eax
    jz   mv_done
    mov  rax, r15
    shr  rax, 16
    movsx eax, ax
    sub  eax, g_dragOff
    sub  eax, L_listY
    mov  ecx, g_contentH
    sub  ecx, L_listH
    imul ecx
    mov  ecx, L_listH
    sub  ecx, th
    jle  mv_done
    idiv ecx
    mov  g_scroll, eax
    call clamp_scroll
    call invalidate
mv_done:
    xor  eax, eax
    jmp  ret_rax
mv_normal:
    cmp  g_tracking, 0
    jne  @F
    mov  DWORD PTR [rsp+70h], 24
    mov  DWORD PTR [rsp+74h], 2
    mov  [rsp+78h], r12
    mov  QWORD PTR [rsp+80h], 0
    lea  rcx, [rsp+70h]
    call TrackMouseEvent
    mov  g_tracking, 1
@@: movsx ecx, r15w
    mov  rax, r15
    shr  rax, 16
    movsx edx, ax
    call hit_test
    cmp  eax, g_hover
    je   @F
    mov  g_hover, eax
    call invalidate
@@: xor  eax, eax
    jmp  ret_rax

m_leave:
    mov  g_tracking, 0
    cmp  g_hover, 0
    je   @F
    mov  g_hover, 0
    call invalidate
@@: xor  eax, eax
    jmp  ret_rax

m_cursor:
    cmp  r15w, 1
    jne  default
    cmp  g_hover, 0
    je   default
    cmp  g_hover, H_SCROLL
    je   default
    xor  ecx, ecx
    mov  edx, 32649
    call LoadCursorW
    mov  rcx, rax
    call SetCursor
    mov  eax, 1
    jmp  ret_rax

m_click:
    movsx ecx, r15w
    mov  [rsp+70h], ecx                 ; x
    mov  rax, r15
    shr  rax, 16
    movsx edx, ax
    call hit_test
    mov  ebx, eax
    cmp  ebx, H_TAB1                    ; take keyboard focus (PgUp/PgDn/Esc), except when
    je   @F                             ; switching to the text tab, which focuses its editor
    mov  rcx, r12
    call SetFocus
@@: cmp  ebx, H_SCROLL
    jne  no_scroll_click
    ; grab the thumb (or jump so the thumb centers under the cursor)
    call thumb_rect
    mov  rax, r15
    shr  rax, 16
    movsx eax, ax
    mov  ecx, eax
    sub  ecx, ty
    js   center
    cmp  ecx, th
    jl   grab
center:
    mov  ecx, th
    shr  ecx, 1
grab:
    mov  g_dragOff, ecx
    mov  g_drag, 1
    mov  rcx, r12
    call SetCapture
    jmp  drag_update
no_scroll_click:
    cmp  ebx, H_THEME
    jne  @F
    xor  g_light, 1
    mov  eax, 2
    sub  eax, g_light                   ; explicit preference: 1 = light, 2 = dark
    mov  g_themePref, eax
    call apply_theme
    jmp  click_done
@@: cmp  ebx, H_TAB0
    jne  @F
    xor  ecx, ecx
    call set_mode
    jmp  click_done
@@: cmp  ebx, H_TAB1
    jne  @F
    mov  ecx, 1
    call set_mode
    jmp  click_done
@@: cmp  ebx, H_DROP
    jne  @F
    cmp  g_busy, 0
    je   drop_open
    call cancel_job                     ; clicking the card while hashing cancels
    jmp  click_done
drop_open:
    call open_dialog
    jmp  click_done
@@: cmp  ebx, H_ROW
    jae  click_row
    cmp  ebx, H_CHIP
    jb   click_done
    cmp  ebx, H_CHIP+NCHIP
    jae  @F
    sub  ebx, H_CHIP
    mov  g_chip, ebx
    mov  g_scroll, 0
    call build_rows
    call invalidate
    jmp  click_done
@@: cmp  ebx, H_BTN+NBTN
    jae  click_done
    cmp  g_busy, 0
    jne  click_done
    cmp  ebx, H_BTN+0
    jne  @F
    call run_file
    jmp  click_done
@@: cmp  ebx, H_BTN+1
    jne  @F
    mov  cl, 1
    call set_visible
    call selection_changed
    jmp  click_done
@@: cmp  ebx, H_BTN+2
    jne  @F
    xor  ecx, ecx
    call set_visible
    call selection_changed
    jmp  click_done
@@: cmp  ebx, H_BTN+3
    jne  @F
    call copy_all
    jmp  click_done
@@: xor  g_upper, 1                     ; hex case toggle
    call apply_case
    call invalidate
    jmp  click_done
click_row:
    sub  ebx, H_ROW
    mov  ecx, ebx
    call row_rect
    lea  rcx, vis
    mov  esi, [rcx+rbx*4]               ; algorithm index
    mov  eax, rx
    add  eax, kk40
    cmp  [rsp+70h], eax
    jge  row_copy
    cmp  g_busy, 0                      ; toggle selection
    jne  click_done
    lea  rcx, ALGO_EN
    xor  BYTE PTR [rcx+rsi], 1
    lea  rax, results
    mov  ecx, esi
    imul ecx, RESSLOT
    mov  WORD PTR [rax+rcx], 0
    call selection_changed
    jmp  click_done
row_copy:
    mov  ecx, esi
    call copy_result
click_done:
    xor  eax, eax
    jmp  ret_rax

m_lup:
    cmp  g_drag, 0
    je   @F
    mov  g_drag, 0
    call ReleaseCapture
    call invalidate
@@: xor  eax, eax
    jmp  ret_rax

m_key:                                  ; keyboard scrolling / Esc cancels
    mov  eax, L_listH
    sub  eax, L_baseH
    cmp  r14, 21h                       ; PgUp
    jne  @F
    sub  g_scroll, eax
    jmp  key_scrolled
@@: cmp  r14, 22h                       ; PgDn
    jne  @F
    add  g_scroll, eax
    jmp  key_scrolled
@@: mov  eax, L_baseH
    cmp  r14, 26h                       ; Up
    jne  @F
    sub  g_scroll, eax
    jmp  key_scrolled
@@: cmp  r14, 28h                       ; Down
    jne  @F
    add  g_scroll, eax
    jmp  key_scrolled
@@: cmp  r14, 24h                       ; Home
    jne  @F
    mov  g_scroll, 0
    jmp  key_scrolled
@@: cmp  r14, 23h                       ; End
    jne  @F
    mov  eax, g_contentH
    mov  g_scroll, eax
    jmp  key_scrolled
@@: cmp  r14, 1Bh                       ; Esc
    jne  default
    cmp  g_busy, 0
    je   default
    call cancel_job
    xor  eax, eax
    jmp  ret_rax
key_scrolled:
    call clamp_scroll
    call invalidate
    xor  eax, eax
    jmp  ret_rax

m_wheel:
    mov  rax, r14
    shr  rax, 16
    movsx eax, ax
    imul eax, L_baseH
    cdq
    mov  ecx, 120
    idiv ecx
    sub  g_scroll, eax
    call clamp_scroll
    call invalidate
    xor  eax, eax
    jmp  ret_rax

m_timer:
    cmp  r14, TIMER_PROG
    je   @F
    mov  rcx, r12
    mov  rdx, r14
    call KillTimer
    mov  g_toastOn, 0
@@: call invalidate
    xor  eax, eax
    jmp  ret_rax

m_drop:
    mov  rcx, r14
    xor  edx, edx
    lea  r8, g_tmpPath
    mov  r9d, 1024
    call DragQueryFileW
    mov  rcx, r14
    call DragFinish
    cmp  g_mode, 0
    je   @F
    xor  ecx, ecx
    call set_mode
@@: lea  rcx, g_tmpPath
    call start_file
    xor  eax, eax
    jmp  ret_rax

m_done:
    cmp  r14, g_gen
    jne  @F
    mov  rcx, g_hThread
    test rcx, rcx
    jz   @F
    mov  edx, -1
    call WaitForSingleObject
    mov  rcx, g_hThread
    call CloseHandle
    mov  g_hThread, 0
    mov  rcx, r12
    mov  edx, TIMER_PROG
    call KillTimer
    cmp  g_ioErr, 0
    je   @F
    lea  rcx, s_ioErrMsg
    call set_toast
@@: call update_search
    call invalidate
    xor  eax, eax
    jmp  ret_rax

m_destroy:
    call stop_worker
    call save_settings
    xor  ecx, ecx
    call PostQuitMessage
    xor  eax, eax

ret_rax:
    RESTORE_ALL 0A8h
    ret
WndProc ENDP

set_edit_fonts PROC FRAME
    sub  rsp, 40
    .allocstack 40
    .endprolog
    mov  rcx, g_hEdit
    mov  edx, WM_SETFONT
    mov  r8, fBody
    mov  r9d, 1
    call SendMessageW
    mov  rcx, g_hSearch
    mov  edx, WM_SETFONT
    mov  r8, fBody
    mov  r9d, 1
    call SendMessageW
    add  rsp, 40
    ret
set_edit_fonts ENDP

; ---------------- entry point ----------------
start PROC FRAME
    SAVE_ALL 108h
    mov  rcx, -4
    call SetProcessDpiAwarenessContext
    xor  ecx, ecx
    call GetModuleHandleW
    mov  g_hInst, rax
    call hf_init
    call load_settings

    mov  QWORD PTR [rsp+0C0h], 1
    mov  QWORD PTR [rsp+0C8h], 0
    mov  QWORD PTR [rsp+0D0h], 0
    lea  rcx, g_gdipTok
    lea  rdx, [rsp+0C0h]
    xor  r8d, r8d
    call GdiplusStartup

    lea  rcx, g_qpf
    call QueryPerformanceFrequency
    call theme_resolve

    lea  rcx, s_class
    lea  rdx, wClass
    mov  r8d, 64
    call u2w
    lea  rcx, s_title
    lea  rdx, wTitle
    mov  r8d, 64
    call u2w
    lea  rcx, s_editcls
    lea  rdx, wEdit
    mov  r8d, 16
    call u2w
    lea  rcx, s_theme
    lea  rdx, wTheme
    mov  r8d, 32
    call u2w
    lea  rcx, s_themeL
    lea  rdx, wThemeL
    mov  r8d, 32
    call u2w

    lea  rdi, [rsp+70h]
    xor  eax, eax
    mov  ecx, 80
    rep  stosb
    mov  DWORD PTR [rsp+70h], 80
    mov  DWORD PTR [rsp+74h], 3
    lea  rax, WndProc
    mov  [rsp+78h], rax
    mov  rax, g_hInst
    mov  [rsp+88h], rax
    mov  rcx, g_hInst                   ; icon resource 1 (app\app.ico)
    mov  edx, 1
    call LoadIconW
    mov  [rsp+90h], rax
    mov  [rsp+0B8h], rax
    xor  ecx, ecx
    mov  edx, 32512
    call LoadCursorW
    mov  [rsp+98h], rax
    lea  rax, wClass
    mov  [rsp+0B0h], rax
    lea  rcx, [rsp+70h]
    call RegisterClassExW

    ; initial size: 1120x800 DIP at the DPI of the monitor under the cursor,
    ; clamped to 92% of its work area, centered
    lea  rcx, [rsp+70h]
    call GetCursorPos
    mov  rcx, [rsp+70h]
    mov  edx, 2
    call MonitorFromPoint
    mov  r12, rax
    mov  DWORD PTR [rsp+78h], 96
    mov  DWORD PTR [rsp+7Ch], 96
    mov  rcx, r12
    xor  edx, edx
    lea  r8, [rsp+78h]
    lea  r9, [rsp+7Ch]
    call GetDpiForMonitor
    mov  DWORD PTR [rsp+80h], 40
    mov  rcx, r12
    lea  rdx, [rsp+80h]
    call GetMonitorInfoW
    mov  r13d, DWORD PTR [rsp+9Ch]
    sub  r13d, DWORD PTR [rsp+94h]
    mov  r14d, DWORD PTR [rsp+0A0h]
    sub  r14d, DWORD PTR [rsp+98h]
    mov  eax, DWORD PTR [rsp+78h]
    imul eax, 1120
    xor  edx, edx
    mov  ecx, 96
    div  ecx
    mov  ebx, eax
    imul eax, r13d, 92
    xor  edx, edx
    mov  ecx, 100
    div  ecx
    cmp  ebx, eax
    cmova ebx, eax
    mov  eax, DWORD PTR [rsp+78h]
    imul eax, 800
    xor  edx, edx
    mov  ecx, 96
    div  ecx
    mov  esi, eax
    imul eax, r14d, 92
    xor  edx, edx
    mov  ecx, 100
    div  ecx
    cmp  esi, eax
    cmova esi, eax
    mov  edi, r13d
    sub  edi, ebx
    sar  edi, 1
    add  edi, DWORD PTR [rsp+94h]
    mov  r15d, r14d
    sub  r15d, esi
    sar  r15d, 1
    add  r15d, DWORD PTR [rsp+98h]

    xor  ecx, ecx
    lea  rdx, wClass
    lea  r8, wTitle
    mov  r9d, 02CF0000h                 ; WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN
    mov  QWORD PTR [rsp+32], rdi
    mov  QWORD PTR [rsp+40], r15
    mov  QWORD PTR [rsp+48], rbx
    mov  QWORD PTR [rsp+56], rsi
    mov  QWORD PTR [rsp+64], 0
    mov  QWORD PTR [rsp+72], 0
    mov  rax, g_hInst
    mov  [rsp+80], rax
    mov  QWORD PTR [rsp+88], 0
    call CreateWindowExW
    mov  rbx, rax
    mov  rcx, rbx
    mov  edx, 5
    call ShowWindow
    mov  rcx, rbx
    call UpdateWindow
    ; a file given on the command line ("Open with", shell menu) is hashed right away
    call GetCommandLineW
    mov  rcx, rax
    lea  rdx, [rsp+70h]
    call CommandLineToArgvW
    test rax, rax
    jz   msgloop
    cmp  DWORD PTR [rsp+70h], 2
    jb   msgloop
    mov  rcx, [rax+8]
    call start_file

msgloop:
    lea  rcx, [rsp+0C0h]
    xor  edx, edx
    xor  r8d, r8d
    xor  r9d, r9d
    call GetMessageW
    test eax, eax
    jle  quit
    cmp  DWORD PTR [rsp+0C8h], WM_KEYDOWN
    jne  dispatch
    mov  ecx, 11h                       ; VK_CONTROL
    call GetKeyState
    test ax, 8000h
    jz   dispatch
    cmp  QWORD PTR [rsp+0D0h], 'O'
    jne  @F
    call open_dialog
    jmp  msgloop
@@: cmp  QWORD PTR [rsp+0D0h], 'F'
    jne  dispatch
    mov  rcx, g_hSearch
    call SetFocus
    mov  rcx, g_hSearch
    mov  edx, 0B1h                      ; EM_SETSEL all
    xor  r8d, r8d
    mov  r9, -1
    call SendMessageW
    jmp  msgloop
dispatch:
    lea  rcx, [rsp+0C0h]
    call TranslateMessage
    lea  rcx, [rsp+0C0h]
    call DispatchMessageW
    jmp  msgloop
quit:
    xor  ecx, ecx
    call ExitProcess
start ENDP

END
