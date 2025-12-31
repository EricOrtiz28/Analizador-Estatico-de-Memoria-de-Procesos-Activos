#define NOMINMAX

#include <iostream>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <vector>
#include <string>
#include <iomanip>
#include <algorithm>
#include <fstream>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ntdll.lib")

// Declaración de NtQueryInformationThread para análisis de hilos
typedef NTSTATUS(NTAPI* pfnNtQueryInformationThread)(
    HANDLE ThreadHandle,
    THREADINFOCLASS ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength
    );

// Función helper para convertir WCHAR a string
std::string WCharToString(const WCHAR* wstr) {
    if (!wstr) return "";
    int size = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 0) return "";
    std::string result(size - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, &result[0], size, nullptr, nullptr);
    return result;
}

class InjectionDetector {
private:
    struct ModuleInfo {
        std::string name;
        LPVOID baseAddress;
        DWORD size;
        std::string fullPath;
        bool inIAT;
    };

    struct DetectionResult {
        bool injectionDetected;
        std::vector<std::string> suspiciousDLLs;
        std::vector<std::string> evidenceFound;
        int confidenceLevel;
    };

public:
    DetectionResult AnalyzeProcess(DWORD pid) {
        DetectionResult result = { false, {}, {}, 0 };

        std::cout << "\n" << std::string(70, '=') << "\n";
        std::cout << "ANALIZANDO PROCESO PID: " << pid << "\n";
        std::cout << std::string(70, '=') << "\n";

        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProcess) {
            std::cout << "ERROR: No se puede acceder al proceso PID " << pid << "\n";
            std::cout << "Codigo de error: " << GetLastError() << "\n";
            return result;
        }

        std::string processName = GetProcessName(hProcess);
        std::string processPath = GetProcessPath(hProcess);

        std::cout << "Proceso: " << processName << "\n";
        std::cout << "Ruta: " << processPath << "\n\n";

        std::cout << "HEURISTICA 1: Analisis de modulos vs Import Address Table (PE Parser)\n";
        std::cout << std::string(50, '-') << "\n";

        std::vector<ModuleInfo> loadedModules = GetLoadedModules(hProcess);
        std::vector<std::string> importedDLLs = GetImportedDLLsFromPE(processPath);

        std::cout << "\nModulos cargados en memoria: " << loadedModules.size() << "\n";
        std::cout << "DLLs en Import Address Table (PE): " << importedDLLs.size() << "\n\n";

        int dllSuspicionCount = 0;
        for (const auto& module : loadedModules) {
            bool foundInIAT = false;
            for (const auto& imported : importedDLLs) {
                if (_stricmp(module.name.c_str(), imported.c_str()) == 0) {
                    foundInIAT = true;
                    break;
                }
            }

            if (!foundInIAT && !IsSystemDLL(module.name)) {
                result.suspiciousDLLs.push_back(module.name);
                result.evidenceFound.push_back("DLL cargada no listada en IAT: " + module.name);
                std::cout << "SOSPECHOSO: " << module.name << " (no en IAT)\n";
                std::cout << "   Direccion base: 0x" << std::hex << module.baseAddress << std::dec << "\n";
                std::cout << "   Ruta: " << module.fullPath << "\n\n";
                dllSuspicionCount++;
            }
        }

        if (dllSuspicionCount > 0) {
            int dllConfidence = (std::min)(60, dllSuspicionCount * 40);
            result.confidenceLevel += dllConfidence;
        }

        std::cout << "\nHEURISTICA 2: Analisis de regiones de memoria virtual\n";
        std::cout << std::string(50, '-') << "\n";
        AnalyzeVADRegions(hProcess, result);

        std::cout << "\nHEURISTICA 3: Deteccion de hilos remotos (CreateRemoteThread)\n";
        std::cout << std::string(50, '-') << "\n";
        AnalyzeRemoteThreads(pid, hProcess, result);

        std::cout << "\nHEURISTICA 4: Deteccion de hooks del sistema\n";
        std::cout << std::string(50, '-') << "\n";
        AnalyzeSystemHooks(pid, result);

        CloseHandle(hProcess);

        result.confidenceLevel = (std::min)(100, result.confidenceLevel);

        if (result.confidenceLevel >= 40) {
            result.injectionDetected = true;
        }

        GenerateReport(pid, result);
        return result;
    }

    void ListAvailableProcesses() {
        std::cout << "\n=== PROCESOS DISPONIBLES PARA ANALISIS ===\n";
        std::cout << std::left << std::setw(8) << "PID"
            << std::setw(25) << "Nombre"
            << "Ruta\n";
        std::cout << std::string(80, '-') << "\n";

        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return;

        PROCESSENTRY32 pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32);

        if (Process32First(hSnapshot, &pe32)) {
            do {
                std::string exeName = WCharToString(pe32.szExeFile);

                if (pe32.th32ProcessID > 4 &&
                    exeName != "System" &&
                    exeName != "csrss.exe") {

                    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe32.th32ProcessID);
                    if (hProcess) {
                        std::string fullPath = GetProcessPath(hProcess);
                        std::cout << std::left << std::setw(8) << pe32.th32ProcessID
                            << std::setw(25) << exeName
                            << fullPath << "\n";
                        CloseHandle(hProcess);
                    }
                }
            } while (Process32Next(hSnapshot, &pe32));
        }
        CloseHandle(hSnapshot);
    }

private:
    std::string GetProcessName(HANDLE hProcess) {
        char processName[MAX_PATH];
        DWORD size = MAX_PATH;
        if (QueryFullProcessImageNameA(hProcess, 0, processName, &size)) {
            std::string fullPath(processName);
            size_t lastSlash = fullPath.find_last_of('\\');
            return (lastSlash != std::string::npos) ? fullPath.substr(lastSlash + 1) : fullPath;
        }
        return "Desconocido";
    }

    std::string GetProcessPath(HANDLE hProcess) {
        char processPath[MAX_PATH];
        DWORD size = MAX_PATH;
        if (QueryFullProcessImageNameA(hProcess, 0, processPath, &size)) {
            return std::string(processPath);
        }
        return "Ruta no disponible";
    }

    std::vector<ModuleInfo> GetLoadedModules(HANDLE hProcess) {
        std::vector<ModuleInfo> modules;
        HMODULE hMods[1024];
        DWORD cbNeeded;

        if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded)) {
            DWORD moduleCount = cbNeeded / sizeof(HMODULE);

            for (DWORD i = 0; i < moduleCount; i++) {
                ModuleInfo moduleInfo;
                char moduleName[MAX_PATH];
                char moduleFullPath[MAX_PATH];

                if (GetModuleBaseNameA(hProcess, hMods[i], moduleName, sizeof(moduleName))) {
                    moduleInfo.name = moduleName;
                }

                if (GetModuleFileNameExA(hProcess, hMods[i], moduleFullPath, sizeof(moduleFullPath))) {
                    moduleInfo.fullPath = moduleFullPath;
                }

                MODULEINFO modInfo;
                if (GetModuleInformation(hProcess, hMods[i], &modInfo, sizeof(modInfo))) {
                    moduleInfo.baseAddress = modInfo.lpBaseOfDll;
                    moduleInfo.size = modInfo.SizeOfImage;
                }

                moduleInfo.inIAT = false;
                modules.push_back(moduleInfo);
            }
        }

        return modules;
    }

    // MEJORA 1: Parser real de PE headers para extraer IAT (VERSIÓN CORREGIDA)
    std::vector<std::string> GetImportedDLLsFromPE(const std::string& executablePath) {
        std::vector<std::string> importedDLLs;

        std::cout << "Parseando PE: " << executablePath << "\n";

        HANDLE hFile = CreateFileA(executablePath.c_str(), GENERIC_READ,
            FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

        if (hFile == INVALID_HANDLE_VALUE) {
            std::cout << "Fallo al abrir archivo, usando lista basica\n";
            importedDLLs.push_back("kernel32.dll");
            importedDLLs.push_back("ntdll.dll");
            importedDLLs.push_back("user32.dll");
            return importedDLLs;
        }

        DWORD fileSize = GetFileSize(hFile, NULL);
        if (fileSize == INVALID_FILE_SIZE || fileSize == 0) {
            std::cout << "Tamanio de archivo invalido\n";
            CloseHandle(hFile);
            importedDLLs.push_back("kernel32.dll");
            importedDLLs.push_back("ntdll.dll");
            return importedDLLs;
        }

        std::cout << "Tamanio archivo: " << fileSize << " bytes\n";

        HANDLE hMapping = CreateFileMappingA(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
        if (!hMapping) {
            std::cout << "Fallo file mapping\n";
            CloseHandle(hFile);
            importedDLLs.push_back("kernel32.dll");
            importedDLLs.push_back("ntdll.dll");
            return importedDLLs;
        }

        LPVOID pBase = MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
        if (!pBase) {
            std::cout << "Fallo MapViewOfFile\n";
            CloseHandle(hMapping);
            CloseHandle(hFile);
            importedDLLs.push_back("kernel32.dll");
            importedDLLs.push_back("ntdll.dll");
            return importedDLLs;
        }

        std::cout << "Archivo mapeado exitosamente\n";

        // DECLARAR TODAS LAS VARIABLES AL INICIO
        PIMAGE_DOS_HEADER pDos = nullptr;
        PIMAGE_NT_HEADERS pNT = nullptr;
        DWORD importRVA = 0;
        DWORD importSize = 0;
        PIMAGE_SECTION_HEADER pSection = nullptr;
        DWORD importFileOffset = 0;
        bool foundSection = false;

        if (fileSize < sizeof(IMAGE_DOS_HEADER)) {
            std::cout << "Archivo muy pequenio para DOS header\n";
            goto cleanup_and_return;
        }

        pDos = (PIMAGE_DOS_HEADER)pBase;

        if (pDos->e_magic != IMAGE_DOS_SIGNATURE) {
            std::cout << "Firma DOS invalida: 0x" << std::hex << pDos->e_magic << std::dec << "\n";
            goto cleanup_and_return;
        }

        std::cout << "DOS header OK, e_lfanew: " << pDos->e_lfanew << "\n";

        if (pDos->e_lfanew < sizeof(IMAGE_DOS_HEADER) ||
            pDos->e_lfanew > fileSize - sizeof(IMAGE_NT_HEADERS)) {
            std::cout << "e_lfanew fuera de rango\n";
            goto cleanup_and_return;
        }

        pNT = (PIMAGE_NT_HEADERS)((BYTE*)pBase + pDos->e_lfanew);

        if (pNT->Signature != IMAGE_NT_SIGNATURE) {
            std::cout << "Firma PE invalida: 0x" << std::hex << pNT->Signature << std::dec << "\n";
            goto cleanup_and_return;
        }

        std::cout << "NT headers OK\n";

        if (pNT->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
            std::cout << "No hay suficientes data directories\n";
            goto cleanup_and_return;
        }

        importRVA = pNT->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        importSize = pNT->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;

        std::cout << "Import Directory RVA: 0x" << std::hex << importRVA << std::dec << "\n";
        std::cout << "Import Directory Size: " << importSize << " bytes\n";

        if (importRVA == 0 || importSize == 0) {
            std::cout << "No hay import directory\n";
            goto cleanup_and_return;
        }

        // Convertir RVA a file offset usando section headers
        pSection = IMAGE_FIRST_SECTION(pNT);
        foundSection = false;

        std::cout << "Buscando seccion para RVA...\n";

        for (int i = 0; i < pNT->FileHeader.NumberOfSections; i++) {
            if (importRVA >= pSection[i].VirtualAddress &&
                importRVA < pSection[i].VirtualAddress + pSection[i].SizeOfRawData) {
                importFileOffset = importRVA - pSection[i].VirtualAddress + pSection[i].PointerToRawData;
                foundSection = true;
                std::cout << "Seccion encontrada: " << (char*)pSection[i].Name << "\n";
                std::cout << "File offset: 0x" << std::hex << importFileOffset << std::dec << "\n";
                break;
            }
        }

        if (!foundSection || importFileOffset >= fileSize) {
            std::cout << "No se pudo convertir RVA a file offset\n";
            goto cleanup_and_return;
        }

        // Parsear imports
        {
            PIMAGE_IMPORT_DESCRIPTOR pImport = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)pBase + importFileOffset);
            int importCount = 0;
            int maxImports = 500;

            std::cout << "Parseando imports...\n";

            while (importCount < maxImports && pImport->Name != 0) {
                DWORD nameFileOffset = 0;
                for (int i = 0; i < pNT->FileHeader.NumberOfSections; i++) {
                    if (pImport->Name >= pSection[i].VirtualAddress &&
                        pImport->Name < pSection[i].VirtualAddress + pSection[i].SizeOfRawData) {
                        nameFileOffset = pImport->Name - pSection[i].VirtualAddress + pSection[i].PointerToRawData;
                        break;
                    }
                }

                if (nameFileOffset > 0 && nameFileOffset < fileSize - 4) {
                    char* dllName = (char*)((BYTE*)pBase + nameFileOffset);

                    size_t len = strnlen(dllName, 256);
                    if (len > 0 && len < 256) {
                        std::string dllNameStr(dllName, len);
                        importedDLLs.push_back(dllNameStr);
                        std::cout << "  Import: " << dllNameStr << "\n";
                    }
                }

                pImport++;
                importCount++;
            }

            std::cout << "Total imports encontrados: " << importedDLLs.size() << "\n";
        }

    cleanup_and_return:
        UnmapViewOfFile(pBase);
        CloseHandle(hMapping);
        CloseHandle(hFile);

        if (importedDLLs.empty()) {
            std::cout << "No se extrajeron imports, usando lista basica\n";
            importedDLLs.push_back("kernel32.dll");
            importedDLLs.push_back("ntdll.dll");
            importedDLLs.push_back("user32.dll");
        }

        return importedDLLs;
    }

    bool IsSystemDLL(const std::string& dllName) {
        std::vector<std::string> systemDLLs = {
            "kernel32.dll", "ntdll.dll", "user32.dll", "gdi32.dll",
            "advapi32.dll", "msvcrt.dll", "ole32.dll", "oleaut32.dll",
            "shell32.dll", "comctl32.dll", "comdlg32.dll", "winspool.drv",
            "winmm.dll", "version.dll", "imm32.dll", "msimg32.dll",
            "kernelbase.dll", "win32u.dll", "gdi32full.dll", "msvcp_win.dll",
            "ucrtbase.dll", "textshaping.dll", "combase.dll", "rpcrt4.dll",
            "uxtheme.dll", "msctf.dll", "sechost.dll", "bcryptprimitives.dll",
            "bcrypt.dll", "shcore.dll", "profapi.dll", "powrprof.dll",
            "kernel.appcore.dll", "cryptsp.dll", "rsaenh.dll", "cryptbase.dll",
            "msvcp140d.dll", "msvcp140.dll", "msvcp140_1d.dll", "msvcp140_1.dll",
            "msvcp140_2d.dll", "msvcp140_2.dll", "vcruntime140d.dll", "vcruntime140.dll",
            "vcruntime140_1d.dll", "vcruntime140_1.dll", "ucrtbased.dll",
            "concrt140d.dll", "concrt140.dll", "ebehmoni.dll", "dbghelp.dll",
            "dbgcore.dll", "targetapp.exe", "targetgui.exe",
            "ws2_32.dll", "shlwapi.dll", "clbcatq.dll", "setupapi.dll",
            "cfgmgr32.dll", "devobj.dll", "wintrust.dll", "crypt32.dll",
            "msasn1.dll", "imagehlp.dll", "propsys.dll", "dwmapi.dll",
            "wtsapi32.dll", "winsta.dll", "textinputframework.dll", 
            "coremessaging.dll", "coreuicomponents.dll", "wintypes.dll", 
            "ntmarta.dll", "winsta.dll", "userenv.dll", "gdiplus.dll", 
            "msftedit.dll", "atl.dll", "dbghelp.dll", "dbgcore.dll"
        };

        return std::find_if(systemDLLs.begin(), systemDLLs.end(),
            [&dllName](const std::string& sysDLL) {
                return _stricmp(dllName.c_str(), sysDLL.c_str()) == 0;
            }) != systemDLLs.end();
    }

    void AnalyzeVADRegions(HANDLE hProcess, DetectionResult& result) {
        MEMORY_BASIC_INFORMATION mbi;
        LPVOID address = 0;
        int suspiciousRegions = 0;

        while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            if (mbi.State == MEM_COMMIT &&
                (mbi.Protect & PAGE_EXECUTE_READWRITE) &&
                mbi.Type == MEM_PRIVATE) {

                suspiciousRegions++;
                if (suspiciousRegions <= 3) {
                    std::cout << "Region sospechosa: 0x" << std::hex << mbi.BaseAddress
                        << " (Tamano: " << std::dec << mbi.RegionSize << " bytes)\n";
                }
            }

            address = (LPBYTE)mbi.BaseAddress + mbi.RegionSize;
        }

        if (suspiciousRegions > 5) {
            int vadConfidence = (std::min)(20, (suspiciousRegions - 5) * 5);
            result.evidenceFound.push_back("Regiones de memoria ejecutables sospechosas: " +
                std::to_string(suspiciousRegions));
            result.confidenceLevel += vadConfidence;
            std::cout << "Total de regiones sospechosas: " << suspiciousRegions << "\n";
        }
        else {
            std::cout << "No se encontraron regiones VAD sospechosas (encontradas: "
                << suspiciousRegions << ", umbral: >5)\n";
        }
    }

    // MEJORA 2: Análisis de start address de hilos para detectar CreateRemoteThread
    void AnalyzeRemoteThreads(DWORD targetPID, HANDLE hProcess, DetectionResult& result) {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnapshot == INVALID_HANDLE_VALUE) return;

        THREADENTRY32 te32;
        te32.dwSize = sizeof(THREADENTRY32);

        int totalThreads = 0;
        int remoteThreadsDetected = 0;

        HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
        FARPROC pLoadLibraryA = GetProcAddress(hKernel32, "LoadLibraryA");

        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        pfnNtQueryInformationThread NtQueryInfoThread = nullptr;

        if (hNtdll) {
            NtQueryInfoThread = (pfnNtQueryInformationThread)GetProcAddress(
                hNtdll, "NtQueryInformationThread");
        }

        if (Thread32First(hSnapshot, &te32)) {
            do {
                if (te32.th32OwnerProcessID == targetPID) {
                    totalThreads++;

                    HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te32.th32ThreadID);
                    if (hThread && NtQueryInfoThread) {
                        PVOID startAddress = nullptr;
                        ULONG returnLength = 0;

                        NTSTATUS status = NtQueryInfoThread(
                            hThread,
                            (THREADINFOCLASS)9,
                            &startAddress,
                            sizeof(startAddress),
                            &returnLength
                        );

                        if (status == 0 && startAddress) {
                            if (startAddress == pLoadLibraryA) {
                                remoteThreadsDetected++;
                                result.evidenceFound.push_back(
                                    "Hilo remoto detectado: CreateRemoteThread(LoadLibraryA)");
                                result.confidenceLevel += 25;
                                std::cout << "CRITICO: Hilo remoto con start address = LoadLibraryA\n";
                                std::cout << "   Thread ID: " << te32.th32ThreadID << "\n";
                                std::cout << "   Start Address: 0x" << std::hex << startAddress << std::dec << "\n";
                            }
                        }

                        CloseHandle(hThread);
                    }
                }
            } while (Thread32Next(hSnapshot, &te32));
        }

        CloseHandle(hSnapshot);

        if (remoteThreadsDetected == 0) {
            if (totalThreads > 10) {
                result.evidenceFound.push_back("Numero inusual de hilos: " + std::to_string(totalThreads));
                result.confidenceLevel += 10;
                std::cout << "Hilos detectados: " << totalThreads << " (inusual)\n";
            }
            else {
                std::cout << "Hilos detectados: " << totalThreads << " (normal)\n";
                std::cout << "No se detectaron hilos remotos especificos\n";
            }
        }
        else {
            std::cout << "TOTAL hilos remotos confirmados: " << remoteThreadsDetected << "\n";
        }
    }

    void AnalyzeSystemHooks(DWORD targetPID, DetectionResult& result) {
        HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, targetPID);
        if (hSnapshot == INVALID_HANDLE_VALUE) {
            std::cout << "No se pudieron analizar hooks\n";
            return;
        }

        MODULEENTRY32 me32;
        me32.dwSize = sizeof(MODULEENTRY32);

        bool hookDLLFound = false;
        if (Module32First(hSnapshot, &me32)) {
            do {
                std::string moduleName = WCharToString(me32.szModule);
                std::string lowerName = moduleName;
                std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::tolower);

                if (lowerName.find("hook") != std::string::npos) {
                    hookDLLFound = true;
                    result.evidenceFound.push_back("DLL de hooking detectada: " + moduleName);
                    result.confidenceLevel += 20;
                    std::cout << "DLL de hooking encontrada: " << moduleName << "\n";
                }
            } while (Module32Next(hSnapshot, &me32));
        }

        CloseHandle(hSnapshot);

        if (!hookDLLFound) {
            std::cout << "No se detectaron DLLs de hooking obvias\n";
        }
    }

    void GenerateReport(DWORD pid, const DetectionResult& result) {
        std::cout << "\n" << std::string(70, '=') << "\n";
        std::cout << "REPORTE FINAL DE DETECCION\n";
        std::cout << std::string(70, '=') << "\n";

        std::cout << "PID Analizado: " << pid << "\n";
        std::cout << "Inyeccion Detectada: " << (result.injectionDetected ? "SI" : "NO") << "\n";
        std::cout << "Nivel de Confianza: " << result.confidenceLevel << "%\n\n";

        if (!result.suspiciousDLLs.empty()) {
            std::cout << "DLLs Sospechosas:\n";
            for (const auto& dll : result.suspiciousDLLs) {
                std::cout << "  - " << dll << "\n";
            }
            std::cout << "\n";
        }

        if (!result.evidenceFound.empty()) {
            std::cout << "Evidencia Encontrada:\n";
            for (const auto& evidence : result.evidenceFound) {
                std::cout << "  - " << evidence << "\n";
            }
            std::cout << "\n";
        }

        if (result.injectionDetected) {
            std::cout << "RECOMENDACIONES:\n";
            std::cout << "  1. Investigar las DLLs sospechosas listadas\n";
            std::cout << "  2. Verificar origen y legitimidad de los modulos\n";
            std::cout << "  3. Ejecutar escaneos antimalware adicionales\n";
            std::cout << "  4. Considerar terminar el proceso si es malicioso\n";
        }

        SaveReportToFile(pid, result);
    }

    void SaveReportToFile(DWORD pid, const DetectionResult& result) {
        std::string filename = "detection_report_" + std::to_string(pid) + ".txt";
        std::ofstream reportFile(filename);

        if (reportFile.is_open()) {
            reportFile << "=== INJECTION DETECTION REPORT (PE PARSER + THREAD ANALYSIS) ===\n";
            reportFile << "PID: " << pid << "\n";
            reportFile << "Detection Time: " << GetCurrentTimestamp() << "\n";
            reportFile << "Injection Detected: " << (result.injectionDetected ? "YES" : "NO") << "\n";
            reportFile << "Confidence Level: " << result.confidenceLevel << "%\n\n";

            if (!result.suspiciousDLLs.empty()) {
                reportFile << "Suspicious DLLs:\n";
                for (const auto& dll : result.suspiciousDLLs) {
                    reportFile << "  - " << dll << "\n";
                }
                reportFile << "\n";
            }

            if (!result.evidenceFound.empty()) {
                reportFile << "Evidence Found:\n";
                for (const auto& evidence : result.evidenceFound) {
                    reportFile << "  - " << evidence << "\n";
                }
            }

            reportFile.close();
            std::cout << "\nReporte guardado en: " << filename << "\n";
        }
    }

    std::string GetCurrentTimestamp() {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char timestamp[64];
        sprintf_s(timestamp, "%02d/%02d/%04d %02d:%02d:%02d",
            st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond);
        return std::string(timestamp);
    }
};

int main() {
    std::cout << "========================================\n";
    std::cout << "  DETECTOR DE INYECCION DLL/HOOKING   \n";
    std::cout << "========================================\n";
    std::cout << "Universidad Nacional de Ingenieria\n";
    std::cout << "Analisis Forense de Memoria\n";

    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    PSID administratorsGroup;
    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &administratorsGroup)) {
        CheckTokenMembership(NULL, administratorsGroup, &isAdmin);
        FreeSid(administratorsGroup);
    }

    if (!isAdmin) {
        std::cout << "ADVERTENCIA: Sin privilegios de administrador\n";
        std::cout << "Se recomienda ejecutar como administrador para mejor precision\n\n";
    }

    InjectionDetector detector;

    while (true) {
        std::cout << "\n=== MENU PRINCIPAL ===\n";
        std::cout << "1. Listar procesos disponibles\n";
        std::cout << "2. Analizar proceso especifico\n";
        std::cout << "3. Analizar TargetApp.exe\n";
        std::cout << "4. Analizar TargetGUI.exe\n";
        std::cout << "5. Salir\n";
        std::cout << "Selecciona: ";

        int option;
        std::cin >> option;

        switch (option) {
        case 1:
            detector.ListAvailableProcesses();
            break;

        case 2: {
            std::cout << "Ingresa el PID: ";
            DWORD pid;
            std::cin >> pid;

            if (pid > 0) {
                detector.AnalyzeProcess(pid);
            }
            else {
                std::cout << "PID invalido\n";
            }
            break;
        }

        case 3: {
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            PROCESSENTRY32 pe32;
            pe32.dwSize = sizeof(PROCESSENTRY32);
            DWORD targetPID = 0;

            if (Process32First(hSnapshot, &pe32)) {
                do {
                    std::string exeName = WCharToString(pe32.szExeFile);
                    if (exeName == "TargetApp.exe") {
                        targetPID = pe32.th32ProcessID;
                        break;
                    }
                } while (Process32Next(hSnapshot, &pe32));
            }
            CloseHandle(hSnapshot);

            if (targetPID > 0) {
                std::cout << "TargetApp.exe encontrado (PID: " << targetPID << ")\n";
                detector.AnalyzeProcess(targetPID);
            }
            else {
                std::cout << "ERROR: TargetApp.exe no encontrado\n";
                std::cout << "Asegurate de que el proceso este ejecutandose\n";
            }
            break;
        }

        case 4: {
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            PROCESSENTRY32 pe32;
            pe32.dwSize = sizeof(PROCESSENTRY32);
            DWORD targetPID = 0;

            if (Process32First(hSnapshot, &pe32)) {
                do {
                    std::string exeName = WCharToString(pe32.szExeFile);
                    if (exeName == "TargetGUI.exe") {
                        targetPID = pe32.th32ProcessID;
                        break;
                    }
                } while (Process32Next(hSnapshot, &pe32));
            }
            CloseHandle(hSnapshot);

            if (targetPID > 0) {
                std::cout << "TargetGUI.exe encontrado (PID: " << targetPID << ")\n";
                detector.AnalyzeProcess(targetPID);
            }
            else {
                std::cout << "ERROR: TargetGUI.exe no encontrado\n";
                std::cout << "Asegurate de que el proceso este ejecutandose\n";
            }
            break;
        }

        case 5:
            std::cout << "Saliendo del detector...\n";
            return 0;

        default:
            std::cout << "Opcion invalida\n";
            break;
        }

        std::cout << "\nPresiona Enter para continuar...";
        std::cin.ignore();
        std::cin.get();
    }

    return 0;
}