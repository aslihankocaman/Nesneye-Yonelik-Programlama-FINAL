#define UNICODE
#define _UNICODE

#include <windows.h>
#include <commctrl.h>
#include <string>
#include <vector>
#include <map>
#include <sstream>
#include <fstream>

enum class Role
{
    Admin = 0,
    User = 1,
    Guest = 2,
    Auditor = 3
};

enum class Action
{
    Read = 0,
    Write = 1,
    Execute = 2,
    Remove = 3
};

enum class Severity
{
    Info,
    Warning,
    Critical
};

std::wstring CurrentDateTime()
{
    SYSTEMTIME st;
    GetLocalTime(&st);

    wchar_t buffer[80];
    wsprintfW(
        buffer,
        L"%02d.%02d.%04d %02d:%02d:%02d",
        st.wDay,
        st.wMonth,
        st.wYear,
        st.wHour,
        st.wMinute,
        st.wSecond
    );

    return buffer;
}

std::wstring RoleToString(Role role)
{
    switch (role)
    {
    case Role::Admin: return L"Yönetici";
    case Role::User: return L"Kullanıcı";
    case Role::Guest: return L"Misafir";
    case Role::Auditor: return L"Denetçi";
    }

    return L"Bilinmiyor";
}

std::wstring ActionToString(Action action)
{
    switch (action)
    {
    case Action::Read: return L"Okuma";
    case Action::Write: return L"Yazma";
    case Action::Execute: return L"Çalıştırma";
    case Action::Remove: return L"Silme";
    }

    return L"Bilinmiyor";
}

std::wstring SeverityToString(Severity severity)
{
    switch (severity)
    {
    case Severity::Info: return L"BİLGİ";
    case Severity::Warning: return L"UYARI";
    case Severity::Critical: return L"KRİTİK";
    }

    return L"BİLGİ";
}

std::wstring YesNo(bool value)
{
    return value ? L"Evet" : L"Hayır";
}

Role IndexToRole(int index)
{
    switch (index)
    {
    case 0: return Role::Admin;
    case 1: return Role::User;
    case 2: return Role::Guest;
    case 3: return Role::Auditor;
    }

    return Role::Guest;
}

Action IndexToAction(int index)
{
    switch (index)
    {
    case 0: return Action::Read;
    case 1: return Action::Write;
    case 2: return Action::Execute;
    case 3: return Action::Remove;
    }

    return Action::Read;
}

std::string ToUtf8(const std::wstring& text)
{
    if (text.empty())
    {
        return "";
    }

    int sizeNeeded = WideCharToMultiByte(
        CP_UTF8,
        0,
        text.c_str(),
        -1,
        nullptr,
        0,
        nullptr,
        nullptr
    );

    if (sizeNeeded <= 0)
    {
        return "";
    }

    std::string result(sizeNeeded - 1, 0);

    WideCharToMultiByte(
        CP_UTF8,
        0,
        text.c_str(),
        -1,
        &result[0],
        sizeNeeded,
        nullptr,
        nullptr
    );

    return result;
}

bool WriteUtf8File(const std::string& path, const std::wstring& content)
{
    std::ofstream file(path, std::ios::binary);

    if (!file)
    {
        return false;
    }

    unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    file.write(reinterpret_cast<char*>(bom), 3);

    std::string utf8 = ToUtf8(content);
    file.write(utf8.c_str(), static_cast<std::streamsize>(utf8.size()));

    return true;
}

class Permission
{
private:
    bool readAllowed;
    bool writeAllowed;
    bool executeAllowed;
    bool removeAllowed;

public:
    Permission(
        bool read = false,
        bool write = false,
        bool execute = false,
        bool remove = false
    )
        : readAllowed(read),
          writeAllowed(write),
          executeAllowed(execute),
          removeAllowed(remove)
    {
    }

    bool Allows(Action action) const
    {
        switch (action)
        {
        case Action::Read: return readAllowed;
        case Action::Write: return writeAllowed;
        case Action::Execute: return executeAllowed;
        case Action::Remove: return removeAllowed;
        }

        return false;
    }

    void Set(Action action, bool value)
    {
        switch (action)
        {
        case Action::Read: readAllowed = value; break;
        case Action::Write: writeAllowed = value; break;
        case Action::Execute: executeAllowed = value; break;
        case Action::Remove: removeAllowed = value; break;
        }
    }

    std::wstring Flags() const
    {
        std::wstring text;

        text += readAllowed ? L"R" : L"-";
        text += writeAllowed ? L"W" : L"-";
        text += executeAllowed ? L"X" : L"-";
        text += removeAllowed ? L"D" : L"-";

        return text;
    }
};

class User
{
private:
    std::wstring username;
    Role role;
    bool locked;
    int failedAttempts;

public:
    User(const std::wstring& username, Role role)
        : username(username),
          role(role),
          locked(false),
          failedAttempts(0)
    {
    }

    std::wstring GetUsername() const
    {
        return username;
    }

    Role GetRole() const
    {
        return role;
    }

    bool IsLocked() const
    {
        return locked;
    }

    int GetFailedAttempts() const
    {
        return failedAttempts;
    }

    void AddFailedAttempt()
    {
        failedAttempts++;

        if (failedAttempts >= 5)
        {
            locked = true;
        }
    }

    void ResetSecurity()
    {
        failedAttempts = 0;
        locked = false;
    }

    std::wstring DisplayText() const
    {
        std::wstring text = username + L" (" + RoleToString(role) + L")";

        if (locked)
        {
            text += L" [KİLİTLİ]";
        }

        return text;
    }
};

class VirtualFile
{
private:
    std::wstring path;
    std::wstring owner;
    std::wstring type;
    int sizeKB;
    bool sensitive;
    bool hidden;
    bool readOnly;
    bool systemFile;
    std::map<Role, Permission> permissions;

public:
    VirtualFile(
        const std::wstring& path,
        const std::wstring& owner,
        const std::wstring& type,
        int sizeKB,
        bool sensitive,
        bool hidden,
        bool readOnly,
        bool systemFile
    )
        : path(path),
          owner(owner),
          type(type),
          sizeKB(sizeKB),
          sensitive(sensitive),
          hidden(hidden),
          readOnly(readOnly),
          systemFile(systemFile)
    {
    }

    std::wstring GetPath() const
    {
        return path;
    }

    std::wstring GetOwner() const
    {
        return owner;
    }

    std::wstring GetType() const
    {
        return type;
    }

    int GetSizeKB() const
    {
        return sizeKB;
    }

    bool IsSensitive() const
    {
        return sensitive;
    }

    bool IsHidden() const
    {
        return hidden;
    }

    bool IsReadOnly() const
    {
        return readOnly;
    }

    bool IsSystemFile() const
    {
        return systemFile;
    }

    void SetPermission(Role role, const Permission& permission)
    {
        permissions[role] = permission;
    }

    void ChangePermission(Role role, Action action, bool value)
    {
        permissions[role].Set(action, value);
    }

    std::wstring PermissionFlags(Role role) const
    {
        auto found = permissions.find(role);

        if (found == permissions.end())
        {
            return L"----";
        }

        return found->second.Flags();
    }

    bool CanAccess(Role role, Action action) const
    {
        if (hidden && role == Role::Guest)
        {
            return false;
        }

        if (readOnly && action == Action::Write)
        {
            return false;
        }

        if (systemFile && role != Role::Admin && (action == Action::Write || action == Action::Remove))
        {
            return false;
        }

        auto found = permissions.find(role);

        if (found == permissions.end())
        {
            return false;
        }

        return found->second.Allows(action);
    }

    std::wstring Details() const
    {
        std::wstringstream ss;

        ss << L"Dosya yolu: " << path << L"\r\n";
        ss << L"Sahip: " << owner << L"\r\n";
        ss << L"Tür: " << type << L"\r\n";
        ss << L"Boyut: " << sizeKB << L" KB\r\n";
        ss << L"Hassas dosya: " << YesNo(sensitive) << L"\r\n";
        ss << L"Gizli dosya: " << YesNo(hidden) << L"\r\n";
        ss << L"Salt okunur: " << YesNo(readOnly) << L"\r\n";
        ss << L"Sistem dosyası: " << YesNo(systemFile) << L"\r\n\r\n";

        ss << L"İzinler:\r\n";
        ss << L"Yönetici : " << PermissionFlags(Role::Admin) << L"\r\n";
        ss << L"Kullanıcı: " << PermissionFlags(Role::User) << L"\r\n";
        ss << L"Misafir  : " << PermissionFlags(Role::Guest) << L"\r\n";
        ss << L"Denetçi  : " << PermissionFlags(Role::Auditor) << L"\r\n\r\n";

        ss << L"R = Okuma\r\n";
        ss << L"W = Yazma\r\n";
        ss << L"X = Çalıştırma\r\n";
        ss << L"D = Silme\r\n";

        return ss.str();
    }
};

class LogEntry
{
private:
    std::wstring timeText;
    Severity severity;
    std::wstring username;
    std::wstring roleText;
    std::wstring actionText;
    std::wstring filePath;
    std::wstring result;
    std::wstring detail;

public:
    LogEntry(
        Severity severity,
        const std::wstring& username,
        const std::wstring& roleText,
        const std::wstring& actionText,
        const std::wstring& filePath,
        const std::wstring& result,
        const std::wstring& detail
    )
        : timeText(CurrentDateTime()),
          severity(severity),
          username(username),
          roleText(roleText),
          actionText(actionText),
          filePath(filePath),
          result(result),
          detail(detail)
    {
    }

    Severity GetSeverity() const
    {
        return severity;
    }

    std::wstring GetTime() const
    {
        return timeText;
    }

    std::wstring GetSeverityText() const
    {
        return SeverityToString(severity);
    }

    std::wstring GetUsername() const
    {
        return username;
    }

    std::wstring GetRoleText() const
    {
        return roleText;
    }

    std::wstring GetActionText() const
    {
        return actionText;
    }

    std::wstring GetFilePath() const
    {
        return filePath;
    }

    std::wstring GetResult() const
    {
        return result;
    }

    std::wstring GetDetail() const
    {
        return detail;
    }

    std::wstring ToLine() const
    {
        std::wstringstream ss;

        ss << L"[" << timeText << L"] ";
        ss << GetSeverityText() << L" | ";
        ss << username << L" (" << roleText << L") | ";
        ss << actionText << L" | ";
        ss << filePath << L" | ";
        ss << result << L" | ";
        ss << detail;

        return ss.str();
    }
};

class PermissionControlSystem
{
private:
    std::vector<User> users;
    std::vector<VirtualFile> files;
    std::vector<LogEntry> logs;

    int totalAccessAttempts;
    int deniedAttempts;
    int criticalEvents;

public:
    PermissionControlSystem()
        : totalAccessAttempts(0),
          deniedAttempts(0),
          criticalEvents(0)
    {
        LoadDefaultData();
    }

    void LoadDefaultData()
    {
        users.clear();
        files.clear();
        logs.clear();

        totalAccessAttempts = 0;
        deniedAttempts = 0;
        criticalEvents = 0;

        users.push_back(User(L"admin", Role::Admin));
        users.push_back(User(L"aslihan", Role::User));
        users.push_back(User(L"mehmet", Role::User));
        users.push_back(User(L"misafir", Role::Guest));
        users.push_back(User(L"denetci", Role::Auditor));

        VirtualFile publicNotes(
            L"C:\\Public\\genel_notlar.txt",
            L"admin",
            L"Metin",
            24,
            false,
            false,
            false,
            false
        );

        publicNotes.SetPermission(Role::Admin, Permission(true, true, true, true));
        publicNotes.SetPermission(Role::User, Permission(true, true, false, false));
        publicNotes.SetPermission(Role::Guest, Permission(true, false, false, false));
        publicNotes.SetPermission(Role::Auditor, Permission(true, false, false, false));
        files.push_back(publicNotes);

        VirtualFile adminPrivate(
            L"C:\\Admin\\yonetici_ozel.txt",
            L"admin",
            L"Gizli Metin",
            12,
            true,
            true,
            false,
            false
        );

        adminPrivate.SetPermission(Role::Admin, Permission(true, true, true, true));
        adminPrivate.SetPermission(Role::User, Permission(false, false, false, false));
        adminPrivate.SetPermission(Role::Guest, Permission(false, false, false, false));
        adminPrivate.SetPermission(Role::Auditor, Permission(true, false, false, false));
        files.push_back(adminPrivate);

        VirtualFile report(
            L"C:\\Users\\aslihan\\Documents\\ogrenci_raporu.doc",
            L"aslihan",
            L"Doküman",
            480,
            false,
            false,
            false,
            false
        );

        report.SetPermission(Role::Admin, Permission(true, true, true, true));
        report.SetPermission(Role::User, Permission(true, true, false, false));
        report.SetPermission(Role::Guest, Permission(false, false, false, false));
        report.SetPermission(Role::Auditor, Permission(true, false, false, false));
        files.push_back(report);

        VirtualFile scanner(
            L"C:\\Security\\guvenlik_tarayici.exe",
            L"admin",
            L"Uygulama",
            2048,
            true,
            false,
            true,
            true
        );

        scanner.SetPermission(Role::Admin, Permission(true, true, true, true));
        scanner.SetPermission(Role::User, Permission(true, false, true, false));
        scanner.SetPermission(Role::Guest, Permission(false, false, false, false));
        scanner.SetPermission(Role::Auditor, Permission(true, false, false, false));
        files.push_back(scanner);

        VirtualFile logsFile(
            L"C:\\Security\\logs\\audit_log.sys",
            L"admin",
            L"Sistem Logu",
            1350,
            true,
            true,
            true,
            true
        );

        logsFile.SetPermission(Role::Admin, Permission(true, true, false, true));
        logsFile.SetPermission(Role::User, Permission(false, false, false, false));
        logsFile.SetPermission(Role::Guest, Permission(false, false, false, false));
        logsFile.SetPermission(Role::Auditor, Permission(true, false, false, false));
        files.push_back(logsFile);

        AddLog(
            Severity::Info,
            L"sistem",
            L"Servis",
            L"Başlatma",
            L"-",
            L"HAZIR",
            L"Varsayılan sanal dosya sistemi yüklendi."
        );
    }

    const std::vector<User>& GetUsers() const
    {
        return users;
    }

    const std::vector<VirtualFile>& GetFiles() const
    {
        return files;
    }

    const std::vector<LogEntry>& GetLogs() const
    {
        return logs;
    }

    int GetTotalAccessAttempts() const
    {
        return totalAccessAttempts;
    }

    int GetDeniedAttempts() const
    {
        return deniedAttempts;
    }

    int GetCriticalEvents() const
    {
        return criticalEvents;
    }

    int GetLockedUserCount() const
    {
        int count = 0;

        for (const auto& user : users)
        {
            if (user.IsLocked())
            {
                count++;
            }
        }

        return count;
    }

    void AddLog(
        Severity severity,
        const std::wstring& username,
        const std::wstring& roleText,
        const std::wstring& actionText,
        const std::wstring& filePath,
        const std::wstring& result,
        const std::wstring& detail
    )
    {
        logs.push_back(LogEntry(
            severity,
            username,
            roleText,
            actionText,
            filePath,
            result,
            detail
        ));

        if (severity == Severity::Critical)
        {
            criticalEvents++;
        }
    }

    std::wstring TryAccess(int userIndex, int fileIndex, Action action)
    {
        if (userIndex < 0 || userIndex >= static_cast<int>(users.size()))
        {
            return L"Kullanıcı seçilmedi.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"Dosya seçilmedi.";
        }

        User& user = users[userIndex];
        const VirtualFile& file = files[fileIndex];

        totalAccessAttempts++;

        if (user.IsLocked())
        {
            deniedAttempts++;

            AddLog(
                Severity::Critical,
                user.GetUsername(),
                RoleToString(user.GetRole()),
                ActionToString(action),
                file.GetPath(),
                L"REDDEDİLDİ",
                L"Kullanıcı hesabı kilitli olduğu için işlem engellendi."
            );

            return L"REDDEDİLDİ: Kullanıcı hesabı kilitli.";
        }

        bool allowed = file.CanAccess(user.GetRole(), action);

        if (allowed)
        {
            AddLog(
                Severity::Info,
                user.GetUsername(),
                RoleToString(user.GetRole()),
                ActionToString(action),
                file.GetPath(),
                L"İZİN VERİLDİ",
                L"Erişim mevcut rol izinlerine göre onaylandı."
            );

            return L"İZİN VERİLDİ: İşlem başarıyla onaylandı.";
        }

        deniedAttempts++;
        user.AddFailedAttempt();

        bool highRisk =
            file.IsSensitive() ||
            file.IsSystemFile() ||
            action == Action::Remove ||
            user.GetRole() == Role::Guest;

        Severity severity = highRisk ? Severity::Critical : Severity::Warning;

        std::wstring detail = L"Erişim rol izinleri, dosya politikası veya güvenlik kuralı nedeniyle reddedildi.";

        if (file.IsSensitive())
        {
            detail += L" Hassas dosya erişimi algılandı.";
        }

        if (file.IsSystemFile())
        {
            detail += L" Sistem dosyasına yetkisiz erişim denemesi.";
        }

        if (user.GetFailedAttempts() >= 5)
        {
            detail += L" Kullanıcı 5 başarısız denemeden sonra kilitlendi.";
            severity = Severity::Critical;
        }

        AddLog(
            severity,
            user.GetUsername(),
            RoleToString(user.GetRole()),
            ActionToString(action),
            file.GetPath(),
            L"REDDEDİLDİ",
            detail
        );

        return L"REDDEDİLDİ: Yetkisiz erişim denemesi kaydedildi.";
    }

    std::wstring GrantPermission(int actingUserIndex, int fileIndex, Role targetRole, Action action)
    {
        if (actingUserIndex < 0 || actingUserIndex >= static_cast<int>(users.size()))
        {
            return L"Geçerli kullanıcı seçilmedi.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"Dosya seçilmedi.";
        }

        const User& actingUser = users[actingUserIndex];

        if (actingUser.GetRole() != Role::Admin)
        {
            AddLog(
                Severity::Warning,
                actingUser.GetUsername(),
                RoleToString(actingUser.GetRole()),
                L"İzin Verme",
                files[fileIndex].GetPath(),
                L"REDDEDİLDİ",
                L"Yönetici olmayan kullanıcı izin değiştirmeye çalıştı."
            );

            return L"Sadece yönetici izin verebilir.";
        }

        files[fileIndex].ChangePermission(targetRole, action, true);

        AddLog(
            Severity::Info,
            actingUser.GetUsername(),
            RoleToString(actingUser.GetRole()),
            L"İzin Verme",
            files[fileIndex].GetPath(),
            L"DEĞİŞTİRİLDİ",
            RoleToString(targetRole) + L" rolüne " + ActionToString(action) + L" izni verildi."
        );

        return L"İzin başarıyla verildi.";
    }

    std::wstring RevokePermission(int actingUserIndex, int fileIndex, Role targetRole, Action action)
    {
        if (actingUserIndex < 0 || actingUserIndex >= static_cast<int>(users.size()))
        {
            return L"Geçerli kullanıcı seçilmedi.";
        }

        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"Dosya seçilmedi.";
        }

        const User& actingUser = users[actingUserIndex];

        if (actingUser.GetRole() != Role::Admin)
        {
            AddLog(
                Severity::Warning,
                actingUser.GetUsername(),
                RoleToString(actingUser.GetRole()),
                L"İzin Kaldırma",
                files[fileIndex].GetPath(),
                L"REDDEDİLDİ",
                L"Yönetici olmayan kullanıcı izin değiştirmeye çalıştı."
            );

            return L"Sadece yönetici izni kaldırabilir.";
        }

        files[fileIndex].ChangePermission(targetRole, action, false);

        AddLog(
            Severity::Info,
            actingUser.GetUsername(),
            RoleToString(actingUser.GetRole()),
            L"İzin Kaldırma",
            files[fileIndex].GetPath(),
            L"DEĞİŞTİRİLDİ",
            RoleToString(targetRole) + L" rolünden " + ActionToString(action) + L" izni kaldırıldı."
        );

        return L"İzin başarıyla kaldırıldı.";
    }

    std::wstring ResetUserLocks(int actingUserIndex)
    {
        if (actingUserIndex < 0 || actingUserIndex >= static_cast<int>(users.size()))
        {
            return L"Geçerli kullanıcı seçilmedi.";
        }

        const User& actingUser = users[actingUserIndex];

        if (actingUser.GetRole() != Role::Admin)
        {
            return L"Sadece yönetici kullanıcı kilitlerini sıfırlayabilir.";
        }

        for (auto& user : users)
        {
            user.ResetSecurity();
        }

        AddLog(
            Severity::Info,
            actingUser.GetUsername(),
            RoleToString(actingUser.GetRole()),
            L"Kilit Sıfırlama",
            L"-",
            L"TAMAMLANDI",
            L"Tüm kullanıcıların başarısız deneme sayıları ve kilit durumları sıfırlandı."
        );

        return L"Kullanıcı kilitleri sıfırlandı.";
    }

    void ClearLogs()
    {
        logs.clear();
        totalAccessAttempts = 0;
        deniedAttempts = 0;
        criticalEvents = 0;

        AddLog(
            Severity::Info,
            L"sistem",
            L"Servis",
            L"Log Temizleme",
            L"-",
            L"TAMAMLANDI",
            L"Güvenlik kayıtları temizlendi."
        );
    }

    std::wstring GetFileDetails(int fileIndex) const
    {
        if (fileIndex < 0 || fileIndex >= static_cast<int>(files.size()))
        {
            return L"Dosya seçilmedi.";
        }

        return files[fileIndex].Details();
    }

    std::wstring SaveReport()
    {
        std::wstringstream report;

        report << L"DOSYA İZİN KONTROL SİSTEMİ - SİSTEM RAPORU\r\n";
        report << L"Rapor zamanı: " << CurrentDateTime() << L"\r\n\r\n";

        report << L"ÖZET\r\n";
        report << L"Toplam kullanıcı: " << users.size() << L"\r\n";
        report << L"Toplam sanal dosya: " << files.size() << L"\r\n";
        report << L"Toplam erişim denemesi: " << totalAccessAttempts << L"\r\n";
        report << L"Reddedilen erişim: " << deniedAttempts << L"\r\n";
        report << L"Kritik olay: " << criticalEvents << L"\r\n";
        report << L"Kilitli kullanıcı: " << GetLockedUserCount() << L"\r\n\r\n";

        report << L"KULLANICILAR\r\n";
        for (const auto& user : users)
        {
            report << L"- " << user.DisplayText()
                   << L" | Başarısız deneme: " << user.GetFailedAttempts()
                   << L"\r\n";
        }

        report << L"\r\nDOSYALAR\r\n";
        for (const auto& file : files)
        {
            report << L"- " << file.GetPath()
                   << L" | Sahip: " << file.GetOwner()
                   << L" | Tür: " << file.GetType()
                   << L" | Boyut: " << file.GetSizeKB() << L" KB"
                   << L" | Hassas: " << YesNo(file.IsSensitive())
                   << L" | Sistem: " << YesNo(file.IsSystemFile())
                   << L"\r\n";
        }

        WriteUtf8File("sistem_raporu.txt", report.str());

        std::wstringstream logText;

        logText << L"DOSYA İZİN KONTROL SİSTEMİ - GÜVENLİK KAYITLARI\r\n";
        logText << L"Dışa aktarma zamanı: " << CurrentDateTime() << L"\r\n\r\n";

        for (const auto& log : logs)
        {
            logText << log.ToLine() << L"\r\n";
        }

        WriteUtf8File("guvenlik_kayitlari.txt", logText.str());

        return L"Rapor kaydedildi: sistem_raporu.txt ve guvenlik_kayitlari.txt";
    }
};

#define ID_USER_COMBO 101
#define ID_ACTION_COMBO 102
#define ID_ROLE_COMBO 103
#define ID_FILE_LIST 104
#define ID_LOG_LIST 105
#define ID_DETAIL_BOX 106

#define ID_TRY_ACCESS 201
#define ID_GRANT_PERMISSION 202
#define ID_REVOKE_PERMISSION 203
#define ID_VIEW_DETAILS 204
#define ID_RESET_LOCKS 205
#define ID_SAVE_REPORT 206
#define ID_CLEAR_LOGS 207
#define ID_LOAD_DEFAULTS 208

class GuiApp
{
private:
    HINSTANCE hInstance;
    HWND mainWindow;

    HWND userCombo;
    HWND actionCombo;
    HWND roleCombo;
    HWND fileList;
    HWND logList;
    HWND detailBox;
    HWND statusBar;

    HWND statUsers;
    HWND statFiles;
    HWND statAttempts;
    HWND statDenied;
    HWND statCritical;
    HWND statLocked;

    HFONT normalFont;
    HFONT titleFont;

    PermissionControlSystem system;

public:
    GuiApp(HINSTANCE instance)
        : hInstance(instance),
          mainWindow(nullptr),
          userCombo(nullptr),
          actionCombo(nullptr),
          roleCombo(nullptr),
          fileList(nullptr),
          logList(nullptr),
          detailBox(nullptr),
          statusBar(nullptr),
          statUsers(nullptr),
          statFiles(nullptr),
          statAttempts(nullptr),
          statDenied(nullptr),
          statCritical(nullptr),
          statLocked(nullptr),
          normalFont(nullptr),
          titleFont(nullptr)
    {
    }

    bool Create()
    {
        INITCOMMONCONTROLSEX icc{};
        icc.dwSize = sizeof(INITCOMMONCONTROLSEX);
        icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES;
        InitCommonControlsEx(&icc);

        normalFont = CreateFontW(
            -17,
            0,
            0,
            0,
            FW_NORMAL,
            FALSE,
            FALSE,
            FALSE,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            DEFAULT_PITCH,
            L"Segoe UI"
        );

        titleFont = CreateFontW(
            -24,
            0,
            0,
            0,
            FW_BOLD,
            FALSE,
            FALSE,
            FALSE,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            DEFAULT_PITCH,
            L"Segoe UI"
        );

        WNDCLASSW wc{};
        wc.lpfnWndProc = GuiApp::WindowProcedure;
        wc.hInstance = hInstance;
        wc.lpszClassName = L"ProfessionalFilePermissionWindow";
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);

        RegisterClassW(&wc);

        mainWindow = CreateWindowExW(
            0,
            L"ProfessionalFilePermissionWindow",
            L"Dosya İzin Kontrol Sistemi Professional v2",
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1180,
            760,
            nullptr,
            nullptr,
            hInstance,
            this
        );

        return mainWindow != nullptr;
    }

    void Show(int nCmdShow)
    {
        ShowWindow(mainWindow, nCmdShow);
        UpdateWindow(mainWindow);
    }

    int Run()
    {
        MSG msg{};

        while (GetMessageW(&msg, nullptr, 0, 0))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        return static_cast<int>(msg.wParam);
    }

private:
    static LRESULT CALLBACK WindowProcedure(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
    {
        GuiApp* app = reinterpret_cast<GuiApp*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

        if (message == WM_NCCREATE)
        {
            CREATESTRUCTW* createStruct = reinterpret_cast<CREATESTRUCTW*>(lParam);
            app = reinterpret_cast<GuiApp*>(createStruct->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
            app->mainWindow = hwnd;
        }

        if (app)
        {
            return app->HandleMessage(hwnd, message, wParam, lParam);
        }

        return DefWindowProcW(hwnd, message, wParam, lParam);
    }

    LRESULT HandleMessage(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam)
    {
        switch (message)
        {
        case WM_CREATE:
            CreateControls(hwnd);
            RefreshAll();
            SetStatus(L"Sistem hazır. Kullanıcı, dosya ve işlem seçerek erişim testi yapabilirsiniz.");
            return 0;

        case WM_COMMAND:
            HandleCommand(LOWORD(wParam), HIWORD(wParam));
            return 0;

        case WM_NOTIFY:
            return HandleNotify(lParam);

        case WM_SIZE:
            if (statusBar)
            {
                SendMessageW(statusBar, WM_SIZE, 0, 0);
            }
            return 0;

        case WM_DESTROY:
            if (normalFont)
            {
                DeleteObject(normalFont);
            }

            if (titleFont)
            {
                DeleteObject(titleFont);
            }

            PostQuitMessage(0);
            return 0;
        }

        return DefWindowProcW(hwnd, message, wParam, lParam);
    }

    HWND MakeLabel(const wchar_t* text, int x, int y, int w, int h)
    {
        HWND label = CreateWindowW(
            L"STATIC",
            text,
            WS_VISIBLE | WS_CHILD,
            x,
            y,
            w,
            h,
            mainWindow,
            nullptr,
            hInstance,
            nullptr
        );

        SendMessageW(label, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);
        return label;
    }

    HWND MakeButton(const wchar_t* text, int x, int y, int w, int h, int id)
    {
        HWND button = CreateWindowW(
            L"BUTTON",
            text,
            WS_VISIBLE | WS_CHILD | WS_TABSTOP,
            x,
            y,
            w,
            h,
            mainWindow,
            reinterpret_cast<HMENU>(id),
            hInstance,
            nullptr
        );

        SendMessageW(button, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);
        return button;
    }

    HWND MakeGroup(const wchar_t* text, int x, int y, int w, int h)
    {
        HWND group = CreateWindowW(
            L"BUTTON",
            text,
            WS_VISIBLE | WS_CHILD | BS_GROUPBOX,
            x,
            y,
            w,
            h,
            mainWindow,
            nullptr,
            hInstance,
            nullptr
        );

        SendMessageW(group, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);
        return group;
    }

    void AddColumn(HWND list, int index, int width, const wchar_t* title)
    {
        LVCOLUMNW column{};
        column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        column.iSubItem = index;
        column.cx = width;
        column.pszText = const_cast<LPWSTR>(title);

        ListView_InsertColumn(list, index, &column);
    }

    void SetListText(HWND list, int row, int column, const std::wstring& text)
    {
        ListView_SetItemText(list, row, column, const_cast<LPWSTR>(text.c_str()));
    }

    void CreateControls(HWND hwnd)
    {
        HWND title = CreateWindowW(
            L"STATIC",
            L"Dosya İzin Kontrol Sistemi",
            WS_VISIBLE | WS_CHILD,
            20,
            12,
            500,
            34,
            hwnd,
            nullptr,
            hInstance,
            nullptr
        );

        SendMessageW(title, WM_SETFONT, reinterpret_cast<WPARAM>(titleFont), TRUE);

        MakeLabel(L"Professional v2 - OOP tabanlı güvenlik ve erişim kontrol simülasyonu", 22, 45, 650, 24);

        MakeGroup(L"Sistem Özeti", 20, 78, 1130, 78);

        statUsers = MakeLabel(L"Kullanıcı: 0", 40, 110, 170, 24);
        statFiles = MakeLabel(L"Dosya: 0", 220, 110, 150, 24);
        statAttempts = MakeLabel(L"Erişim Denemesi: 0", 380, 110, 200, 24);
        statDenied = MakeLabel(L"Reddedilen: 0", 590, 110, 170, 24);
        statCritical = MakeLabel(L"Kritik Olay: 0", 770, 110, 170, 24);
        statLocked = MakeLabel(L"Kilitli Kullanıcı: 0", 950, 110, 180, 24);

        MakeGroup(L"Erişim Kontrol Paneli", 20, 165, 1130, 82);

        MakeLabel(L"Aktif Kullanıcı:", 40, 198, 125, 24);
        userCombo = CreateWindowW(
            L"COMBOBOX",
            nullptr,
            WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST | WS_TABSTOP,
            165,
            195,
            220,
            200,
            hwnd,
            reinterpret_cast<HMENU>(ID_USER_COMBO),
            hInstance,
            nullptr
        );

        MakeLabel(L"İşlem:", 410, 198, 65, 24);
        actionCombo = CreateWindowW(
            L"COMBOBOX",
            nullptr,
            WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST | WS_TABSTOP,
            475,
            195,
            185,
            200,
            hwnd,
            reinterpret_cast<HMENU>(ID_ACTION_COMBO),
            hInstance,
            nullptr
        );

        MakeLabel(L"Hedef Rol:", 690, 198, 90, 24);
        roleCombo = CreateWindowW(
            L"COMBOBOX",
            nullptr,
            WS_VISIBLE | WS_CHILD | CBS_DROPDOWNLIST | WS_TABSTOP,
            780,
            195,
            190,
            200,
            hwnd,
            reinterpret_cast<HMENU>(ID_ROLE_COMBO),
            hInstance,
            nullptr
        );

        SendMessageW(userCombo, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);
        SendMessageW(actionCombo, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);
        SendMessageW(roleCombo, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);

        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Okuma"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Yazma"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Çalıştırma"));
        SendMessageW(actionCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Silme"));
        SendMessageW(actionCombo, CB_SETCURSEL, 0, 0);

        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Yönetici"));
        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Kullanıcı"));
        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Misafir"));
        SendMessageW(roleCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"Denetçi"));
        SendMessageW(roleCombo, CB_SETCURSEL, 2, 0);

        MakeGroup(L"Sanal Dosya Sistemi", 20, 260, 710, 220);

        fileList = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            WC_LISTVIEWW,
            L"",
            WS_VISIBLE | WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            35,
            288,
            680,
            175,
            hwnd,
            reinterpret_cast<HMENU>(ID_FILE_LIST),
            hInstance,
            nullptr
        );

        SendMessageW(fileList, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);
        ListView_SetExtendedListViewStyle(fileList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

        AddColumn(fileList, 0, 260, L"Dosya Yolu");
        AddColumn(fileList, 1, 90, L"Sahip");
        AddColumn(fileList, 2, 90, L"Tür");
        AddColumn(fileList, 3, 80, L"Boyut");
        AddColumn(fileList, 4, 75, L"Hassas");
        AddColumn(fileList, 5, 80, L"Sistem");

        MakeGroup(L"Dosya Detayı", 750, 260, 400, 220);

        detailBox = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            L"EDIT",
            L"",
            WS_VISIBLE | WS_CHILD | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
            765,
            288,
            370,
            175,
            hwnd,
            reinterpret_cast<HMENU>(ID_DETAIL_BOX),
            hInstance,
            nullptr
        );

        SendMessageW(detailBox, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);

        MakeButton(L"Erişimi Dene", 20, 492, 150, 36, ID_TRY_ACCESS);
        MakeButton(L"İzin Ver", 180, 492, 130, 36, ID_GRANT_PERMISSION);
        MakeButton(L"İzni Kaldır", 320, 492, 130, 36, ID_REVOKE_PERMISSION);
        MakeButton(L"Dosya Detayı", 460, 492, 135, 36, ID_VIEW_DETAILS);
        MakeButton(L"Kilitleri Sıfırla", 605, 492, 145, 36, ID_RESET_LOCKS);
        MakeButton(L"Rapor Kaydet", 760, 492, 135, 36, ID_SAVE_REPORT);
        MakeButton(L"Logları Temizle", 905, 492, 145, 36, ID_CLEAR_LOGS);
        MakeButton(L"Varsayılanı Yükle", 1060, 492, 90, 36, ID_LOAD_DEFAULTS);

        MakeGroup(L"Güvenlik Kayıtları", 20, 540, 1130, 150);

        logList = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            WC_LISTVIEWW,
            L"",
            WS_VISIBLE | WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            35,
            568,
            1100,
            105,
            hwnd,
            reinterpret_cast<HMENU>(ID_LOG_LIST),
            hInstance,
            nullptr
        );

        SendMessageW(logList, WM_SETFONT, reinterpret_cast<WPARAM>(normalFont), TRUE);
        ListView_SetExtendedListViewStyle(logList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

        AddColumn(logList, 0, 145, L"Zaman");
        AddColumn(logList, 1, 80, L"Seviye");
        AddColumn(logList, 2, 110, L"Kullanıcı");
        AddColumn(logList, 3, 110, L"İşlem");
        AddColumn(logList, 4, 270, L"Dosya");
        AddColumn(logList, 5, 100, L"Sonuç");
        AddColumn(logList, 6, 280, L"Açıklama");

        statusBar = CreateWindowExW(
            0,
            STATUSCLASSNAMEW,
            nullptr,
            WS_VISIBLE | WS_CHILD,
            0,
            0,
            0,
            0,
            hwnd,
            nullptr,
            hInstance,
            nullptr
        );
    }

    void HandleCommand(int commandId, int notificationCode)
    {
        if (commandId == ID_USER_COMBO && notificationCode == CBN_SELCHANGE)
        {
            SetStatus(L"Aktif kullanıcı değiştirildi.");
            return;
        }

        switch (commandId)
        {
        case ID_TRY_ACCESS:
            OnTryAccess();
            break;

        case ID_GRANT_PERMISSION:
            OnGrantPermission();
            break;

        case ID_REVOKE_PERMISSION:
            OnRevokePermission();
            break;

        case ID_VIEW_DETAILS:
            OnViewDetails();
            break;

        case ID_RESET_LOCKS:
            OnResetLocks();
            break;

        case ID_SAVE_REPORT:
            OnSaveReport();
            break;

        case ID_CLEAR_LOGS:
            system.ClearLogs();
            RefreshAll();
            SetStatus(L"Loglar temizlendi.");
            break;

        case ID_LOAD_DEFAULTS:
            system.LoadDefaultData();
            RefreshAll();
            SetStatus(L"Varsayılan demo veri yüklendi.");
            break;
        }
    }

    LRESULT HandleNotify(LPARAM lParam)
    {
        LPNMHDR header = reinterpret_cast<LPNMHDR>(lParam);

        if (header->hwndFrom == fileList && header->code == LVN_ITEMCHANGED)
        {
            NMLISTVIEW* change = reinterpret_cast<NMLISTVIEW*>(lParam);

            if ((change->uNewState & LVIS_SELECTED) != 0)
            {
                UpdateDetails();
            }

            return 0;
        }

        if (header->hwndFrom == logList && header->code == NM_CUSTOMDRAW)
        {
            return HandleLogCustomDraw(reinterpret_cast<NMLVCUSTOMDRAW*>(lParam));
        }

        return 0;
    }

    LRESULT HandleLogCustomDraw(NMLVCUSTOMDRAW* draw)
    {
        if (draw->nmcd.dwDrawStage == CDDS_PREPAINT)
        {
            return CDRF_NOTIFYITEMDRAW;
        }

        if (draw->nmcd.dwDrawStage == CDDS_ITEMPREPAINT)
        {
            int index = static_cast<int>(draw->nmcd.dwItemSpec);

            const auto& logs = system.GetLogs();

            if (index >= 0 && index < static_cast<int>(logs.size()))
            {
                Severity severity = logs[index].GetSeverity();

                if (severity == Severity::Info)
                {
                    draw->clrText = RGB(20, 90, 40);
                }
                else if (severity == Severity::Warning)
                {
                    draw->clrText = RGB(190, 110, 0);
                }
                else
                {
                    draw->clrText = RGB(190, 20, 20);
                }
            }

            return CDRF_DODEFAULT;
        }

        return CDRF_DODEFAULT;
    }

    int SelectedUserIndex() const
    {
        int index = static_cast<int>(SendMessageW(userCombo, CB_GETCURSEL, 0, 0));
        return index < 0 ? 0 : index;
    }

    int SelectedActionIndex() const
    {
        int index = static_cast<int>(SendMessageW(actionCombo, CB_GETCURSEL, 0, 0));
        return index < 0 ? 0 : index;
    }

    int SelectedRoleIndex() const
    {
        int index = static_cast<int>(SendMessageW(roleCombo, CB_GETCURSEL, 0, 0));
        return index < 0 ? 2 : index;
    }

    int SelectedFileIndex() const
    {
        return ListView_GetNextItem(fileList, -1, LVNI_SELECTED);
    }

    void OnTryAccess()
    {
        std::wstring result = system.TryAccess(
            SelectedUserIndex(),
            SelectedFileIndex(),
            IndexToAction(SelectedActionIndex())
        );

        RefreshAll();
        SetStatus(result);
    }

    void OnGrantPermission()
    {
        std::wstring result = system.GrantPermission(
            SelectedUserIndex(),
            SelectedFileIndex(),
            IndexToRole(SelectedRoleIndex()),
            IndexToAction(SelectedActionIndex())
        );

        RefreshAll();
        SetStatus(result);
    }

    void OnRevokePermission()
    {
        std::wstring result = system.RevokePermission(
            SelectedUserIndex(),
            SelectedFileIndex(),
            IndexToRole(SelectedRoleIndex()),
            IndexToAction(SelectedActionIndex())
        );

        RefreshAll();
        SetStatus(result);
    }

    void OnViewDetails()
    {
        std::wstring details = system.GetFileDetails(SelectedFileIndex());

        MessageBoxW(
            mainWindow,
            details.c_str(),
            L"Dosya Detayı",
            MB_OK | MB_ICONINFORMATION
        );
    }

    void OnResetLocks()
    {
        std::wstring result = system.ResetUserLocks(SelectedUserIndex());

        RefreshAll();
        SetStatus(result);
    }

    void OnSaveReport()
    {
        std::wstring result = system.SaveReport();

        RefreshAll();
        SetStatus(result);

        MessageBoxW(
            mainWindow,
            L"Rapor ve güvenlik kayıtları proje klasörüne kaydedildi:\n\nsistem_raporu.txt\nguvenlik_kayitlari.txt",
            L"Rapor Kaydedildi",
            MB_OK | MB_ICONINFORMATION
        );
    }

    void RefreshAll()
    {
        RefreshUsers();
        RefreshFiles();
        RefreshLogs();
        UpdateDashboard();
        UpdateDetails();
    }

    void RefreshUsers()
    {
        int previous = SelectedUserIndex();

        SendMessageW(userCombo, CB_RESETCONTENT, 0, 0);

        const auto& users = system.GetUsers();

        for (const auto& user : users)
        {
            std::wstring text = user.DisplayText();
            SendMessageW(userCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text.c_str()));
        }

        if (!users.empty())
        {
            if (previous < 0 || previous >= static_cast<int>(users.size()))
            {
                previous = 0;
            }

            SendMessageW(userCombo, CB_SETCURSEL, previous, 0);
        }
    }

    void RefreshFiles()
    {
        int previous = SelectedFileIndex();

        ListView_DeleteAllItems(fileList);

        const auto& files = system.GetFiles();

        for (int i = 0; i < static_cast<int>(files.size()); i++)
        {
            const auto& file = files[i];

            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = i;

            std::wstring path = file.GetPath();
            item.pszText = const_cast<LPWSTR>(path.c_str());

            ListView_InsertItem(fileList, &item);

            SetListText(fileList, i, 1, file.GetOwner());
            SetListText(fileList, i, 2, file.GetType());
            SetListText(fileList, i, 3, std::to_wstring(file.GetSizeKB()) + L" KB");
            SetListText(fileList, i, 4, YesNo(file.IsSensitive()));
            SetListText(fileList, i, 5, YesNo(file.IsSystemFile()));
        }

        if (!files.empty())
        {
            if (previous < 0 || previous >= static_cast<int>(files.size()))
            {
                previous = 0;
            }

            ListView_SetItemState(fileList, previous, LVIS_SELECTED, LVIS_SELECTED);
        }
    }

    void RefreshLogs()
    {
        ListView_DeleteAllItems(logList);

        const auto& logs = system.GetLogs();

        for (int i = 0; i < static_cast<int>(logs.size()); i++)
        {
            const auto& log = logs[i];

            LVITEMW item{};
            item.mask = LVIF_TEXT;
            item.iItem = i;

            std::wstring timeText = log.GetTime();
            item.pszText = const_cast<LPWSTR>(timeText.c_str());

            ListView_InsertItem(logList, &item);

            SetListText(logList, i, 1, log.GetSeverityText());
            SetListText(logList, i, 2, log.GetUsername());
            SetListText(logList, i, 3, log.GetActionText());
            SetListText(logList, i, 4, log.GetFilePath());
            SetListText(logList, i, 5, log.GetResult());
            SetListText(logList, i, 6, log.GetDetail());
        }

        if (!logs.empty())
        {
            ListView_EnsureVisible(logList, static_cast<int>(logs.size() - 1), FALSE);
        }
    }

    void UpdateDashboard()
    {
        SetWindowTextW(statUsers, (L"Kullanıcı: " + std::to_wstring(system.GetUsers().size())).c_str());
        SetWindowTextW(statFiles, (L"Dosya: " + std::to_wstring(system.GetFiles().size())).c_str());
        SetWindowTextW(statAttempts, (L"Erişim Denemesi: " + std::to_wstring(system.GetTotalAccessAttempts())).c_str());
        SetWindowTextW(statDenied, (L"Reddedilen: " + std::to_wstring(system.GetDeniedAttempts())).c_str());
        SetWindowTextW(statCritical, (L"Kritik Olay: " + std::to_wstring(system.GetCriticalEvents())).c_str());
        SetWindowTextW(statLocked, (L"Kilitli Kullanıcı: " + std::to_wstring(system.GetLockedUserCount())).c_str());
    }

    void UpdateDetails()
    {
        std::wstring details = system.GetFileDetails(SelectedFileIndex());
        SetWindowTextW(detailBox, details.c_str());
    }

    void SetStatus(const std::wstring& text)
    {
        if (statusBar)
        {
            SendMessageW(statusBar, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(text.c_str()));
        }
    }
};

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int nCmdShow)
{
    GuiApp app(hInstance);

    if (!app.Create())
    {
        MessageBoxW(
            nullptr,
            L"Uygulama penceresi oluşturulamadı.",
            L"Hata",
            MB_OK | MB_ICONERROR
        );

        return 0;
    }

    app.Show(nCmdShow);
    return app.Run();
}
