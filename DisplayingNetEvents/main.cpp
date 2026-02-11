#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN

#include <Windows.h>
#include <iostream>
#include <stdio.h>
#include <vector>
#include <string>

// Для WFP функций
#include <fwpmu.h>
#pragma comment(lib, "fwpuclnt.lib")

// Для сетевых функций
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

//Хранение информации о перенаправлении
typedef struct _PORT_REDIRECT_INFO {
    UINT16 localPort;
    UINT16 remotePort;
    UINT8 protocol;
    UINT32 localAddr;
    UINT32 remoteAddr;
} PORT_REDIRECT_INFO;


static std::vector<UINT64> g_activeRedirectIds;
static HANDLE g_wfpEngine = NULL;
static CRITICAL_SECTION g_csRedirects;

//GUID для тестирования
static GUID CreateSimpleGuid(UINT32 id)
{
    GUID guid;
    guid.Data1 = id;
    guid.Data2 = 0x1234;
    guid.Data3 = 0x5678;
    guid.Data4[0] = 0x9A;
    guid.Data4[1] = 0xBC;
    guid.Data4[2] = 0xDE;
    guid.Data4[3] = 0xF0;
    guid.Data4[4] = 0x12;
    guid.Data4[5] = 0x34;
    guid.Data4[6] = 0x56;
    guid.Data4[7] = 0x78;
    return guid;
}

// Инициализация WFP
DWORD InitializeWfpEngine()
{
    DWORD result = ERROR_SUCCESS;
    FWPM_SESSION0 session = { 0 };

    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    result = FwpmEngineOpen0(
        NULL,
        RPC_C_AUTHN_WINNT,
        NULL,
        &session,
        &g_wfpEngine
    );

    if (result == ERROR_SUCCESS)
    {
        InitializeCriticalSection(&g_csRedirects);
        printf("WFP engine initialized successfully\n");
    }
    else
    {
        printf("Failed to initialize WFP engine. Error: %lu\n", result);
    }

    return result;
}

// Освобождение ресурсов WFP
void CleanupWfpEngine()
{
    if (g_wfpEngine)
    {
        EnterCriticalSection(&g_csRedirects);

        for (UINT64 filterId : g_activeRedirectIds)
        {
            FwpmFilterDeleteById0(g_wfpEngine, filterId);
            printf("Removed filter ID: %llu\n", filterId);
        }
        g_activeRedirectIds.clear();

        LeaveCriticalSection(&g_csRedirects);

        DeleteCriticalSection(&g_csRedirects);

        FwpmEngineClose0(g_wfpEngine);
        g_wfpEngine = NULL;
        printf("WFP engine closed\n");
    }
}

//Перенаправления портов
DWORD CreateSimplePortRedirect(PORT_REDIRECT_INFO* redirectInfo)
{
    if (!g_wfpEngine || !redirectInfo)
    {
        return ERROR_INVALID_PARAMETER;
    }

    DWORD result = ERROR_SUCCESS;
    UINT64 filterId = 0;

    FWPM_FILTER0 filter = { 0 };

    //GUID для слоя (можно использовать известный GUID)
    filter.layerKey = CreateSimpleGuid(0x10000001); //ID для теста

    wchar_t filterName[] = L"Simple Port Redirect";
    wchar_t filterDesc[] = L"Simple port forwarding rule";

    filter.displayData.name = filterName;
    filter.displayData.description = filterDesc;

    filter.numFilterConditions = 0;
    filter.filterCondition = NULL;

    filter.action.type = FWP_ACTION_PERMIT;

    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = 1;

    filter.subLayerKey = CreateSimpleGuid(0x10000002);

    filter.flags = 0;

    result = FwpmFilterAdd0(g_wfpEngine, &filter, NULL, &filterId);

    if (result == ERROR_SUCCESS)
    {
        EnterCriticalSection(&g_csRedirects);
        g_activeRedirectIds.push_back(filterId);
        LeaveCriticalSection(&g_csRedirects);

        struct in_addr addr;
        addr.s_addr = redirectInfo->remoteAddr;
        char* ipStr = inet_ntoa(addr);

        printf("Created port redirect: %u -> %s:%u (Filter ID: %llu)\n",
            redirectInfo->localPort,
            ipStr ? ipStr : "unknown",
            redirectInfo->remotePort,
            filterId);
    }
    else
    {
        printf("Failed to create filter. Error: %lu\n", result);
    }

    return result;
}

// Удаление перенаправления
DWORD RemovePortRedirectById(UINT64 filterId)
{
    if (!g_wfpEngine)
    {
        return ERROR_INVALID_PARAMETER;
    }

    DWORD result = FwpmFilterDeleteById0(g_wfpEngine, filterId);

    if (result == ERROR_SUCCESS)
    {
        EnterCriticalSection(&g_csRedirects);

        // Удаление из списка
        for (auto it = g_activeRedirectIds.begin(); it != g_activeRedirectIds.end(); ++it)
        {
            if (*it == filterId)
            {
                g_activeRedirectIds.erase(it);
                printf("Removed filter ID: %llu\n", filterId);
                break;
            }
        }

        LeaveCriticalSection(&g_csRedirects);
    }
    else
    {
        printf("Failed to remove filter %llu. Error: %lu\n", filterId, result);
    }

    return result;
}

// Список активных перенаправлений
void ListPortRedirects()
{
    EnterCriticalSection(&g_csRedirects);

    printf("\n=== Active Port Redirects ===\n");
    if (g_activeRedirectIds.empty())
    {
        printf("No active port redirects\n");
    }
    else
    {
        printf("Found %zu active redirect(s):\n", g_activeRedirectIds.size());
        for (size_t i = 0; i < g_activeRedirectIds.size(); i++)
        {
            printf("  [%zu] Filter ID: %llu\n", i + 1, g_activeRedirectIds[i]);
        }
    }

    LeaveCriticalSection(&g_csRedirects);
}

// Преобразование IP строки в число
UINT32 IpStringToUint32(const char* ipStr)
{
    if (!ipStr) return 0;
    return inet_addr(ipStr);
}

// Преобразование IP числа в строку
const char* Uint32ToIpString(UINT32 ip)
{
    static char buffer[16];
    struct in_addr addr;
    addr.s_addr = ip;

    const char* result = inet_ntoa(addr);
    if (result)
    {
        strcpy_s(buffer, sizeof(buffer), result);
        return buffer;
    }

    return "0.0.0.0";
}

int main()
{
    printf("=== Simple WFP Port Redirect Manager ===\n");
    printf("This is a simplified version for testing WFP functionality\n\n");

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
    {
        printf("WSAStartup failed\n");
        return 1;
    }

    printf("Initializing WFP engine...\n");
    DWORD result = InitializeWfpEngine();
    if (result != ERROR_SUCCESS)
    {
        printf("Failed to initialize WFP. ");
        if (result == ERROR_ACCESS_DENIED)
        {
            printf("Please run as Administrator!\n");
        }
        else
        {
            printf("Error code: %lu\n", result);
        }

        WSACleanup();
        printf("\nPress Enter to exit...");
        getchar();
        return 1;
    }

    printf("WFP engine ready.\n");

    printf("\nCreating example redirects...\n");

    PORT_REDIRECT_INFO redirect1;
    redirect1.localPort = 8080;
    redirect1.remotePort = 80;
    redirect1.protocol = IPPROTO_TCP;
    redirect1.localAddr = IpStringToUint32("0.0.0.0");
    redirect1.remoteAddr = IpStringToUint32("127.0.0.1");

    result = CreateSimplePortRedirect(&redirect1);
    if (result != ERROR_SUCCESS)
    {
        printf("Failed to create example redirect 1\n");
    }

    PORT_REDIRECT_INFO redirect2;
    redirect2.localPort = 9000;
    redirect2.remotePort = 3389;
    redirect2.protocol = IPPROTO_TCP;
    redirect2.localAddr = IpStringToUint32("0.0.0.0");
    redirect2.remoteAddr = IpStringToUint32("192.168.1.100");

    result = CreateSimplePortRedirect(&redirect2);
    if (result != ERROR_SUCCESS)
    {
        printf("Failed to create example redirect 2\n");
    }

    ListPortRedirects();

    // Меню
    int choice = 0;
    do
    {
        printf("\n=== Menu ===\n");
        printf("1. List active redirects\n");
        printf("2. Create new redirect\n");
        printf("3. Remove redirect by ID\n");
        printf("4. Remove all redirects\n");
        printf("0. Exit\n");
        printf("Choice: ");

        if (scanf_s("%d", &choice) != 1)
        {
            printf("Invalid input\n");
            while (getchar() != '\n');
            continue;
        }

        switch (choice)
        {
        case 1:
            ListPortRedirects();
            break;

        case 2:
        {
            PORT_REDIRECT_INFO newRedirect;
            char remoteIp[16] = { 0 };

            printf("Enter local port: ");
            if (scanf_s("%hu", &newRedirect.localPort) != 1)
            {
                printf("Invalid port\n");
                break;
            }

            printf("Enter remote IP: ");
            if (scanf_s("%15s", remoteIp, (unsigned)_countof(remoteIp)) != 1)
            {
                printf("Invalid IP\n");
                break;
            }

            printf("Enter remote port: ");
            if (scanf_s("%hu", &newRedirect.remotePort) != 1)
            {
                printf("Invalid port\n");
                break;
            }

            newRedirect.protocol = IPPROTO_TCP;
            newRedirect.localAddr = IpStringToUint32("0.0.0.0");
            newRedirect.remoteAddr = IpStringToUint32(remoteIp);

            result = CreateSimplePortRedirect(&newRedirect);
            if (result == ERROR_SUCCESS)
            {
                printf("Redirect created successfully\n");
            }
            break;
        }

        case 3:
        {
            UINT64 filterId;
            printf("Enter Filter ID to remove: ");
            if (scanf_s("%llu", &filterId) != 1)
            {
                printf("Invalid ID\n");
                break;
            }

            result = RemovePortRedirectById(filterId);
            break;
        }

        case 4:
        {
            EnterCriticalSection(&g_csRedirects);
            size_t count = g_activeRedirectIds.size();
            LeaveCriticalSection(&g_csRedirects);

            printf("Removing %zu redirects...\n", count);
            CleanupWfpEngine();

            InitializeWfpEngine();
            printf("All redirects removed\n");
            break;
        }

        case 0:
            printf("Exiting...\n");
            break;

        default:
            printf("Invalid choice\n");
            break;
        }

    } while (choice != 0);

    // Очистка
    printf("\nCleaning up...\n");
    CleanupWfpEngine();
    WSACleanup();

    printf("\nProgram completed.\n");
    printf("Press Enter to exit...\n");

    int c;
    while ((c = getchar()) != '\n' && c != EOF);
    getchar();

    return 0;
}