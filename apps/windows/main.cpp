#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <filesystem>
#include <string>
#include <vector>
#include <cwctype>
#include <algorithm>
#include "savlink/trusted_peers.hpp"

namespace {
constexpr int LIST_ID=1001, DRIVE_ID=1002, REFRESH_ID=1003, MOUNT_ID=1004, NAME_ID=1005, RENAME_ID=1006;
constexpr UINT TIMER_ID=1;
constexpr COLORREF BG=RGB(12,16,24), SIDEBAR=RGB(15,20,30), CARD=RGB(22,29,42), CARD_ALT=RGB(27,36,51);
constexpr COLORREF TEXT=RGB(235,241,250), MUTED=RGB(143,157,179), ACCENT=RGB(91,151,255), GREEN=RGB(78,201,145);
struct Session { std::string id; std::wstring name, drive; HANDLE process{}, event{}; ULONGLONG unmount_requested_at{}; bool unmount_warned{}; };
std::vector<savlink::trust::TrustedPeer> peers;
std::vector<Session> sessions;
HWND peer_list{}, drive_edit{}, name_edit{}, status_text{}, mount_button{}, refresh_button{}, rename_button{}, count_text{}, detail_title{}, detail_subtitle{}, drive_label{}, name_label{}, section_label{};
HBRUSH bg_brush{}, card_brush{}, input_brush{}, sidebar_brush{};
HFONT font_regular{}, font_small{}, font_bold{}, font_title{};
std::filesystem::path app_dir, project_dir;
int client_w=1080, client_h=740;

std::wstring widen(const std::string& s) {
    if(s.empty()) return {};
    int n=MultiByteToWideChar(CP_UTF8,0,s.c_str(),(int)s.size(),nullptr,0);
    std::wstring out((size_t)n,L'\0');
    MultiByteToWideChar(CP_UTF8,0,s.c_str(),(int)s.size(),out.data(),n);
    return out;
}
void set_font(HWND h, HFONT f=font_regular) { if(h) SendMessageW(h,WM_SETFONT,(WPARAM)f,TRUE); }
void status(const wchar_t* s) { if(status_text) SetWindowTextW(status_text,s); }
int session_for(const std::string& id) {
    for(size_t i=0;i<sessions.size();++i) if(sessions[i].id==id) return (int)i;
    return -1;
}
bool drive_in_use(wchar_t letter) {
    DWORD mask=GetLogicalDrives();
    if(mask==0) return true;
    return (mask & (1UL << (towupper(letter)-L'A'))) != 0;
}
std::wstring suggest_drive(const std::string& id) {
    int si=session_for(id);
    if(si>=0) return sessions[(size_t)si].drive;
    for(wchar_t c=L'S';c<=L'Z';++c) {
        if(drive_in_use(c)) continue;
        bool reserved=false;
        for(const auto& s:sessions) if(!s.drive.empty() && s.drive[0]==c) reserved=true;
        if(!reserved) return std::wstring{c,L':'};
    }
    return L"";
}
bool cleanup_sessions() {
    bool changed=false;
    for(auto it=sessions.begin();it!=sessions.end();) {
        if(WaitForSingleObject(it->process,0)==WAIT_OBJECT_0) {
            DWORD exit_code=0; GetExitCodeProcess(it->process,&exit_code);
            CloseHandle(it->process); if(it->event) CloseHandle(it->event);
            it=sessions.erase(it); changed=true;
            status(exit_code==ERROR_SUCCESS ? L"Drive disconnected. Windows has released the mount." :
                L"A mount worker stopped. Open the matching savlink-<drive>.log for diagnostics.");
        } else ++it;
    }
    return changed;
}
void update_button();
void layout(HWND w) {
    RECT r{}; GetClientRect(w,&r); client_w=r.right; client_h=r.bottom;
    const int left=260, right=client_w-32, panel_w=right-left;
    MoveWindow(peer_list,left,190,(std::max)(360,panel_w-370),(std::max)(220,client_h-310),TRUE);
    MoveWindow(detail_title,right-330,206,300,34,TRUE);
    MoveWindow(detail_subtitle,right-330,242,300,44,TRUE);
    MoveWindow(section_label,left,150,500,28,TRUE);
    MoveWindow(name_label,right-330,320,280,22,TRUE);
    MoveWindow(name_edit,right-330,348,300,38,TRUE);
    MoveWindow(rename_button,right-330,396,300,42,TRUE);
    MoveWindow(drive_label,right-330,465,280,22,TRUE);
    MoveWindow(drive_edit,right-330,493,95,40,TRUE);
    MoveWindow(mount_button,right-225,493,195,42,TRUE);
    MoveWindow(refresh_button,right-330,555,300,42,TRUE);
    MoveWindow(status_text,left,client_h-76,panel_w,46,TRUE);
}
void refresh() {
    const auto previous=SendMessageW(peer_list,LB_GETCURSEL,0,0);
    std::string selected_id;
    if(previous!=LB_ERR && (size_t)previous<peers.size()) selected_id=peers[(size_t)previous].device_id;
    SendMessageW(peer_list,LB_RESETCONTENT,0,0);
    peers=savlink::trust::list_trusted_peers();
    for(const auto& p:peers) {
        std::wstring label=widen(p.name.rfind("peer-",0)==0?"Unnamed device":p.name);
        SendMessageW(peer_list,LB_ADDSTRING,0,(LPARAM)label.c_str());
    }
    if(count_text) {
        std::wstring count=std::to_wstring(peers.size())+L" paired device"+(peers.size()==1?L"":L"s");
        SetWindowTextW(count_text,count.c_str());
    }
    if(!peers.empty()) {
        LRESULT restore=0;
        if(!selected_id.empty()) for(size_t i=0;i<peers.size();++i)
            if(peers[i].device_id==selected_id) { restore=(LRESULT)i; break; }
        SendMessageW(peer_list,LB_SETCURSEL,restore,0);
        auto d=suggest_drive(peers[(size_t)restore].device_id);
        if(!d.empty()) SetWindowTextW(drive_edit,d.c_str());
        SetWindowTextW(name_edit,widen(peers[(size_t)restore].name.rfind("peer-",0)==0?"":peers[(size_t)restore].name).c_str());
        SetWindowTextW(detail_title,widen(peers[(size_t)restore].name.rfind("peer-",0)==0?"Paired device":peers[(size_t)restore].name).c_str());
    } else {
        SetWindowTextW(detail_title,L"No device selected");
        SetWindowTextW(detail_subtitle,L"Pair a device to get started. Your trusted devices will appear here.");
        SetWindowTextW(name_edit,L"");
    }
    update_button();
    if(peers.empty()) status(L"No paired devices yet. Pairing controls are the next integration milestone.");
    else status(L"Your trusted devices are saved on this PC. Select one to mount its shared storage.");
}
void update_button() {
    auto sel=SendMessageW(peer_list,LB_GETCURSEL,0,0);
    if(sel!=LB_ERR && (size_t)sel<peers.size() && session_for(peers[(size_t)sel].device_id)>=0)
        SetWindowTextW(mount_button,L"Unmount drive");
    else SetWindowTextW(mount_button,L"Mount in Explorer");
    InvalidateRect(mount_button,nullptr,TRUE);
}
void selection_changed() {
    auto sel=SendMessageW(peer_list,LB_GETCURSEL,0,0);
    if(sel==LB_ERR || (size_t)sel>=peers.size()) return;
    const auto& p=peers[(size_t)sel];
    auto d=suggest_drive(p.device_id);
    if(!d.empty()) SetWindowTextW(drive_edit,d.c_str());
    SetWindowTextW(name_edit,widen(p.name.rfind("peer-",0)==0?"":p.name).c_str());
    SetWindowTextW(detail_title,widen(p.name.rfind("peer-",0)==0?"Paired device":p.name).c_str());
    int si=session_for(p.device_id);
    SetWindowTextW(detail_subtitle,si>=0?L"Trusted device  •  Mount session active":L"Trusted device  •  Ready to connect");
    update_button();
}
void rename_selected() {
    auto sel=SendMessageW(peer_list,LB_GETCURSEL,0,0);
    if(sel==LB_ERR || (size_t)sel>=peers.size()) { status(L"Select a device before changing its name."); return; }
    wchar_t raw[65]{}; GetWindowTextW(name_edit,raw,65);
    std::wstring value=raw;
    if(value.empty() || value.size()>64 || std::any_of(value.begin(),value.end(),[](wchar_t c){
        return !((c>=L'a'&&c<=L'z')||(c>=L'A'&&c<=L'Z')||(c>=L'0'&&c<=L'9')||c==L'-'||c==L'_');
    })) { status(L"Use 1-64 letters, numbers, hyphens or underscores."); return; }
    auto& p=peers[(size_t)sel];
    try {
        savlink::trust::trust_peer(p.device_id,p.fingerprint,p.public_key_hex,std::string(value.begin(),value.end()));
        refresh(); status(L"Device name saved.");
    } catch(const std::exception&) { status(L"Could not save this device name."); }
}
void mount_selected() {
    auto selected=SendMessageW(peer_list,LB_GETCURSEL,0,0);
    if(selected==LB_ERR || (size_t)selected>=peers.size()) { status(L"Select a paired device first."); return; }
    const auto peer=peers[(size_t)selected];
    int existing=session_for(peer.device_id);
    if(existing>=0) {
        auto& s=sessions[(size_t)existing];
        if(s.event && SetEvent(s.event)) {
            s.unmount_requested_at=GetTickCount64(); s.unmount_warned=false;
            status(L"Unmount requested. Waiting for active filesystem operations to finish...");
        } else status(L"Could not signal the mount worker to unmount.");
        return;
    }
    if(peer.public_key_hex.empty()) { status(L"Secure pairing is incomplete for this device."); return; }
    wchar_t raw[16]{}; GetWindowTextW(drive_edit,raw,16);
    std::wstring letter=raw;
    if(letter.size()==1) letter+=L":";
    if(letter.size()!=2 || letter[1]!=L':' ||
       !((letter[0]>=L'A'&&letter[0]<=L'Z')||(letter[0]>=L'a'&&letter[0]<=L'z'))) {
        status(L"Enter a drive letter such as S:."); return;
    }
    letter[0]=(wchar_t)towupper(letter[0]);
    bool drive_reserved=drive_in_use(letter[0]);
    for(const auto& s:sessions) if(!s.drive.empty() && s.drive[0]==letter[0]) drive_reserved=true;
    if(drive_reserved) {
        const auto alternative=suggest_drive(peer.device_id);
        if(alternative.empty() || alternative[0]==letter[0]) {
            status(L"No free SavLink drive letter is available (S: through Z:)."); return;
        }
        letter=alternative; SetWindowTextW(drive_edit,letter.c_str());
    }
    auto node=app_dir/L"savlink-node.exe";
    if(!std::filesystem::exists(node)) { status(L"savlink-node.exe must be beside this app."); return; }
    const std::wstring event_name=L"Local\\SavLinkUnmount_"+widen(peer.device_id)+L"_"+letter[0];
    SetLastError(ERROR_SUCCESS);
    HANDLE ev=CreateEventW(nullptr,TRUE,FALSE,event_name.c_str());
    if(!ev || GetLastError()==ERROR_ALREADY_EXISTS) {
        if(ev) CloseHandle(ev);
        status(L"A previous mount control is still active for this device. Refresh after it exits."); return;
    }
    const auto log_path=app_dir/(std::wstring(L"savlink-")+letter[0]+L".log");
    SECURITY_ATTRIBUTES log_security{sizeof(SECURITY_ATTRIBUTES),nullptr,TRUE};
    HANDLE log=CreateFileW(log_path.c_str(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&log_security,
        CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(log==INVALID_HANDLE_VALUE) { CloseHandle(ev); status(L"Could not create the mount diagnostic log."); return; }
    std::wstring cmd=L"\""+node.wstring()+L"\" --auto-mount "+widen(peer.device_id)+L" auto "+letter+L" \""+event_name+L"\"";
    std::vector<wchar_t> writable(cmd.begin(),cmd.end()); writable.push_back(L'\0');
    STARTUPINFOW si{}; si.cb=sizeof(si); si.dwFlags=STARTF_USESTDHANDLES;
    si.hStdOutput=log; si.hStdError=log; si.hStdInput=log;
    PROCESS_INFORMATION pi{};
    if(!CreateProcessW(node.c_str(),writable.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW,
        nullptr,project_dir.c_str(),&si,&pi)) {
        CloseHandle(log); CloseHandle(ev); status(L"Could not launch mount worker."); return;
    }
    CloseHandle(log); CloseHandle(pi.hThread);
    sessions.push_back({peer.device_id,widen(peer.name),letter,pi.hProcess,ev});
    refresh(); status(L"Connecting to the selected device. The drive will appear when the session is ready.");
}
void rounded(HDC dc,RECT r,COLORREF color,int radius=14) {
    HBRUSH b=CreateSolidBrush(color); HPEN p=CreatePen(PS_SOLID,1,color);
    auto ob=(HBRUSH)SelectObject(dc,b); auto op=(HPEN)SelectObject(dc,p);
    RoundRect(dc,r.left,r.top,r.right,r.bottom,radius,radius);
    SelectObject(dc,ob); SelectObject(dc,op); DeleteObject(b); DeleteObject(p);
}
void draw_button(const DRAWITEMSTRUCT* d) {
    bool primary=(int)d->CtlID==MOUNT_ID;
    bool hot=(d->itemState&ODS_HOTLIGHT)!=0, down=(d->itemState&ODS_SELECTED)!=0;
    COLORREF fill=primary?ACCENT:(hot?RGB(44,57,78):CARD_ALT);
    if(down) fill=primary?RGB(67,126,225):RGB(35,47,66);
    RECT r=d->rcItem; rounded(d->hDC,r,fill,10);
    SetBkMode(d->hDC,TRANSPARENT); SetTextColor(d->hDC,primary?RGB(255,255,255):TEXT);
    wchar_t text[128]{}; GetWindowTextW(d->hwndItem,text,128);
    DrawTextW(d->hDC,text,-1,&r,DT_CENTER|DT_VCENTER|DT_SINGLELINE);
}
LRESULT CALLBACK wndproc(HWND w,UINT m,WPARAM wp,LPARAM lp) {
    switch(m) {
    case WM_CREATE: {
        bg_brush=CreateSolidBrush(BG); card_brush=CreateSolidBrush(CARD); input_brush=CreateSolidBrush(CARD_ALT); sidebar_brush=CreateSolidBrush(SIDEBAR);
        font_regular=CreateFontW(17,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_DONTCARE,L"Segoe UI");
        font_small=CreateFontW(14,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_DONTCARE,L"Segoe UI");
        font_bold=CreateFontW(18,0,0,0,FW_SEMIBOLD,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_DONTCARE,L"Segoe UI");
        font_title=CreateFontW(34,0,0,0,FW_SEMIBOLD,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH|FF_DONTCARE,L"Segoe UI");
        auto label=[&](const wchar_t* t,int x,int y,int width,int height,HFONT f=font_regular) {
            HWND h=CreateWindowW(L"STATIC",t,WS_CHILD|WS_VISIBLE,x,y,width,height,w,nullptr,nullptr,nullptr); set_font(h,f); return h;
        };
        label(L"SAVLINK",28,28,190,34,font_bold);
        label(L"LOCAL STORAGE, CONNECTED.",28,61,205,22,font_small);
        label(L"YOUR SPACE",28,126,190,20,font_small);
        label(L"Devices",28,162,190,32,font_bold);
        label(L"Settings",28,204,190,30,font_regular);
        label(L"CONNECTED STORAGE",260,38,400,20,font_small);
        label(L"Your devices",260,64,560,48,font_title);
        label(L"Secure access to folders shared by your trusted devices.",262,119,650,28,font_regular);
        count_text=label(L"0 paired devices",260,155,400,24,font_small);
        section_label=label(L"TRUSTED DEVICES",260,183,400,25,font_bold);
        peer_list=CreateWindowExW(0,L"LISTBOX",nullptr,WS_CHILD|WS_VISIBLE|WS_VSCROLL|LBS_NOTIFY|LBS_NOINTEGRALHEIGHT|LBS_OWNERDRAWFIXED|LBS_HASSTRINGS,
            260,210,420,400,w,(HMENU)LIST_ID,nullptr,nullptr); set_font(peer_list);
        detail_title=label(L"No device selected",710,220,300,34,font_bold);
        detail_subtitle=label(L"Pair a device to get started. Your trusted devices will appear here.",710,260,300,48,font_small);
        name_label=label(L"DEVICE NAME",710,320,300,22,font_small);
        name_edit=CreateWindowExW(0,L"EDIT",L"",WS_CHILD|WS_VISIBLE|ES_AUTOHSCROLL,710,348,300,38,w,(HMENU)NAME_ID,nullptr,nullptr); set_font(name_edit);
        rename_button=CreateWindowW(L"BUTTON",L"Save device name",WS_CHILD|WS_VISIBLE|BS_OWNERDRAW,710,396,300,42,w,(HMENU)RENAME_ID,nullptr,nullptr);
        drive_label=label(L"EXPLORER DRIVE",710,465,300,22,font_small);
        drive_edit=CreateWindowExW(0,L"EDIT",L"S:",WS_CHILD|WS_VISIBLE|ES_AUTOHSCROLL,710,493,95,40,w,(HMENU)DRIVE_ID,nullptr,nullptr); set_font(drive_edit);
        mount_button=CreateWindowW(L"BUTTON",L"Mount in Explorer",WS_CHILD|WS_VISIBLE|BS_OWNERDRAW,815,493,195,42,w,(HMENU)MOUNT_ID,nullptr,nullptr);
        refresh_button=CreateWindowW(L"BUTTON",L"Refresh devices",WS_CHILD|WS_VISIBLE|BS_OWNERDRAW,710,555,300,42,w,(HMENU)REFRESH_ID,nullptr,nullptr);
        status_text=label(L"Loading trusted devices...",260,client_h-76,740,46,font_small);
        for(HWND h:{peer_list,name_edit,drive_edit}) SendMessageW(h,EM_SETLIMITTEXT,64,0);
        for(HWND h:{name_edit,drive_edit}) set_font(h);
        refresh(); SetTimer(w,TIMER_ID,250,nullptr); return 0;
    }
    case WM_SIZE: layout(w); InvalidateRect(w,nullptr,TRUE); return 0;
    case WM_MEASUREITEM: {
        auto* mi=(MEASUREITEMSTRUCT*)lp; if(mi->CtlID==LIST_ID) mi->itemHeight=58; return TRUE;
    }
    case WM_DRAWITEM: {
        auto* d=(DRAWITEMSTRUCT*)lp;
        if(d->CtlID==MOUNT_ID || d->CtlID==REFRESH_ID || d->CtlID==RENAME_ID) { draw_button(d); return TRUE; }
        if(d->CtlID==LIST_ID) {
            RECT r=d->rcItem; bool selected=(d->itemState&ODS_SELECTED)!=0;
            HBRUSH b=CreateSolidBrush(selected?RGB(39,65,101):CARD); FillRect(d->hDC,&r,b); DeleteObject(b);
            if(d->itemID<peers.size()) {
                const auto& p=peers[d->itemID]; int si=session_for(p.device_id);
                SetBkMode(d->hDC,TRANSPARENT); SetTextColor(d->hDC,TEXT);
                std::wstring nm=widen(p.name.rfind("peer-",0)==0?"Unnamed device":p.name);
                RECT name=r; name.left+=18; name.top+=8; name.bottom-=24;
                DrawTextW(d->hDC,nm.c_str(),-1,&name,DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS);
                SetTextColor(d->hDC,MUTED);
                std::wstring sub=si>=0?L"CONNECTED  •  "+sessions[(size_t)si].drive:L"PAIRED  •  READY TO CONNECT";
                RECT sr=r; sr.left+=18; sr.top+=31;
                DrawTextW(d->hDC,sub.c_str(),-1,&sr,DT_LEFT|DT_VCENTER|DT_SINGLELINE);
                if(si>=0) { HBRUSH dot=CreateSolidBrush(GREEN); RECT dr{r.right-25,r.top+23,r.right-15,r.top+33}; FillRect(d->hDC,&dr,dot); DeleteObject(dot); }
            }
            return TRUE;
        }
        return FALSE;
    }
    case WM_COMMAND:
        if(LOWORD(wp)==REFRESH_ID) refresh();
        else if(LOWORD(wp)==MOUNT_ID) mount_selected();
        else if(LOWORD(wp)==RENAME_ID) rename_selected();
        else if(LOWORD(wp)==LIST_ID && HIWORD(wp)==LBN_SELCHANGE) selection_changed();
        return 0;
    case WM_TIMER:
        if(cleanup_sessions()) refresh();
        else {
            const ULONGLONG now=GetTickCount64();
            for(auto& s:sessions) {
                constexpr ULONGLONG UNMOUNT_GRACE_MS=12000;
                if(s.unmount_requested_at && !s.unmount_warned && now-s.unmount_requested_at>=UNMOUNT_GRACE_MS) {
                    s.unmount_warned=true;
                    if(TerminateProcess(s.process,ERROR_TIMEOUT))
                        status(L"Unmount exceeded 12 seconds. Stopped the isolated mount worker; close files before unmounting to avoid interrupting transfers.");
                    else status(L"Unmount exceeded 12 seconds and the worker could not be stopped. Still monitoring it.");
                }
            }
            update_button();
        }
        return 0;
    case WM_CTLCOLORSTATIC: {
        HDC dc=(HDC)wp; SetTextColor(dc,MUTED); SetBkMode(dc,TRANSPARENT); return (LRESULT)bg_brush;
    }
    case WM_CTLCOLOREDIT: {
        HDC dc=(HDC)wp; SetTextColor(dc,TEXT); SetBkColor(dc,CARD_ALT); return (LRESULT)input_brush;
    }
    case WM_CTLCOLORLISTBOX: {
        HDC dc=(HDC)wp; SetTextColor(dc,TEXT); SetBkColor(dc,CARD); return (LRESULT)card_brush;
    }
    case WM_ERASEBKGND: {
        HDC dc=(HDC)wp; RECT r; GetClientRect(w,&r); FillRect(dc,&r,bg_brush);
        RECT side{0,0,228,r.bottom}; FillRect(dc,&side,sidebar_brush);
        HPEN pen=CreatePen(PS_SOLID,1,RGB(35,44,60)); auto old=(HPEN)SelectObject(dc,pen);
        MoveToEx(dc,228,0,nullptr); LineTo(dc,228,r.bottom); SelectObject(dc,old); DeleteObject(pen);
        rounded(dc,RECT{244,178,r.right-18,r.bottom-91},CARD,18);
        rounded(dc,RECT{694,202,r.right-18,r.bottom-91},CARD,18);
        return 1;
    }
    case WM_DESTROY:
        KillTimer(w,TIMER_ID);
        for(auto& s:sessions) { if(s.event) CloseHandle(s.event); if(s.process) CloseHandle(s.process); }
        DeleteObject(bg_brush); DeleteObject(card_brush); DeleteObject(input_brush); DeleteObject(sidebar_brush);
        DeleteObject(font_regular); DeleteObject(font_small); DeleteObject(font_bold); DeleteObject(font_title);
        PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(w,m,wp,lp);
}
}
int WINAPI WinMain(HINSTANCE inst,HINSTANCE,LPSTR,int show) {
    wchar_t path[32768]{}; DWORD n=GetModuleFileNameW(nullptr,path,32768);
    if(!n||n>=32768) return 1;
    app_dir=std::filesystem::path(path).parent_path(); project_dir=app_dir.parent_path();
    std::filesystem::current_path(project_dir);
    const wchar_t cls[]=L"SavLinkDesktopAppV2";
    WNDCLASSW wc{}; wc.lpfnWndProc=wndproc; wc.hInstance=inst; wc.lpszClassName=cls;
    wc.hCursor=LoadCursorW(nullptr,MAKEINTRESOURCEW(32512)); wc.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);
    if(!RegisterClassW(&wc)) return 1;
    HWND win=CreateWindowExW(0,cls,L"SavLink — Connected Storage",WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,CW_USEDEFAULT,1100,780,nullptr,nullptr,inst,nullptr);
    if(!win) return 1;
    ShowWindow(win,show); UpdateWindow(win);
    MSG msg{}; while(GetMessageW(&msg,nullptr,0,0)>0) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return (int)msg.wParam;
}