# InjectionDetector

InjectionDetector es una herramienta de análisis forense básica para Windows, desarrollada en C++ y orientada a detectar indicios de inyección DLL, carga sospechosa de módulos y comportamiento de hooking en procesos en ejecución.

El proyecto no implementa un motor de defensa en tiempo real ni una plataforma de monitoreo continua. Su propósito es analizar un proceso específico y producir un reporte de evidencia basado en varias heurísticas del sistema operativo y del formato PE.

## Objetivo

Resolver el problema de identificar señales de sospecha asociadas a técnicas de inyección de código en procesos Windows, como:

- carga de DLLs que no aparecen en la Import Address Table (IAT) del ejecutable;
- regiones de memoria privada ejecutables con permisos sospechosos;
- hilos remotos que apuntan a funciones como LoadLibraryA;
- módulos con nombres que sugieren hooking.

## Qué hace realmente el proyecto

El programa ofrece una interfaz de consola que permite:

- listar procesos disponibles en el sistema;
- analizar un proceso a partir de su PID;
- analizar automáticamente los procesos TargetApp.exe y TargetGUI.exe si están en ejecución;
- inspeccionar módulos cargados en memoria;
- parsear el ejecutable para extraer DLLs importadas desde la tabla de importación;
- generar un reporte en consola y guardar un archivo de texto con los resultados.

## Funcionalidades principales

### 1. Listado de procesos

El programa recorre la tabla de procesos del sistema y muestra:

- PID;
- nombre del ejecutable;
- ruta del ejecutable.

### 2. Análisis de un proceso específico

Al analizar un proceso, el programa realiza las siguientes comprobaciones:

- obtiene el nombre y la ruta del proceso;
- enumera los módulos cargados en memoria;
- parsea el archivo PE para extraer las DLLs importadas;
- compara módulos cargados con las DLLs importadas;
- revisa regiones de memoria virtual con permisos ejecutables;
- analiza hilos del proceso para detectar patrones relacionados con CreateRemoteThread;
- busca módulos con nombres que contienen la palabra hook.

### 3. Generación de reporte

Al finalizar el análisis, el programa:

- calcula un nivel de confianza;
- marca el proceso como "injection detected" cuando el nivel alcanza el umbral definido en el código;
- muestra un resumen en consola;
- guarda un archivo con el nombre `detection_report_<PID>.txt`.

## Cómo funciona y flujo del sistema

El flujo del sistema es el siguiente:

```mermaid
flowchart TD
    A[Inicio del programa] --> B[Verificar privilegios de administrador]
    B --> C[Mostrar menú principal]
    C --> D{Opción elegida}
    D -->|1| E[Listar procesos]
    D -->|2| F[Analizar PID ingresado]
    D -->|3| G[Analizar TargetApp.exe]
    D -->|4| H[Analizar TargetGUI.exe]
    D -->|5| I[Salir]

    E --> C
    F --> J[Obtener información del proceso]
    G --> J
    H --> J
    J --> K[Analizar módulos cargados]
    K --> L[Parsear PE y extraer imports]
    L --> M[Evaluar heurísticas de sospecha]
    M --> N[Calcular nivel de confianza]
    N --> O[Generar reporte en consola]
    O --> P[Guardar archivo de reporte]
    P --> C
```

### Proceso de análisis

1. Se abre el proceso mediante Windows API.
2. Se recupera el nombre y la ruta del ejecutable.
3. Se obtienen los módulos cargados con `EnumProcessModules` y `GetModuleInformation`.
4. Se parsea el PE del archivo para localizar la Import Directory y extraer DLLs de importación.
5. Se comparan los módulos cargados con las DLLs importadas.
6. Se inspeccionan regiones de memoria virtual con `VirtualQueryEx`.
7. Se revisan los hilos del proceso y, cuando es posible, se consulta el start address con `NtQueryInformationThread`.
8. Se busca evidencia de hooking mediante nombres de módulos.
9. Se genera el resultado final y el reporte.

## Arquitectura y componentes

El proyecto está implementado en un único archivo fuente con una estructura muy sencilla:

- `InjectionDetector.cpp`: contiene toda la lógica del detector.
- Clase `InjectionDetector`: encapsula las funciones de análisis y generación de reportes.
- Función `main()`: define la interfaz de consola y el menú de interacción.

### Componentes principales

- `AnalyzeProcess(DWORD pid)`: orquesta el análisis completo de un proceso.
- `ListAvailableProcesses()`: muestra los procesos del sistema.
- `GetLoadedModules(HANDLE hProcess)`: obtiene módulos cargados en memoria.
- `GetImportedDLLsFromPE(const std::string& executablePath)`: parsea el PE para extraer imports.
- `AnalyzeVADRegions(...)`: inspecciona regiones de memoria virtual.
- `AnalyzeRemoteThreads(...)`: revisa hilos y señales de CreateRemoteThread.
- `AnalyzeSystemHooks(...)`: busca módulos relacionados con hooking.
- `GenerateReport(...)` y `SaveReportToFile(...)`: imprimen y guardan el resultado.

## Estructura del proyecto

```text
InjectionDetector/
├── InjectionDetector.cpp
├── InjectionDetector.sln
├── InjectionDetector.vcxproj
├── InjectionDetector.vcxproj.filters
├── InjectionDetector.vcxproj.user
├── x64/
│   └── Debug/
│       └── artefactos de compilación
```

## Tecnologías utilizadas

### Lenguaje

- C++

### APIs y bibliotecas de Windows

- Win32 API
- PSAPI
- Toolhelp API (`CreateToolhelp32Snapshot`, `Process32First`, `Process32Next`, `Module32First`, `Module32Next`)
- Windows NT internals (`NtQueryInformationThread`) para inspección de hilos
- Gestión de archivos con `fstream`

### Formatos y estructuras usados

- PE headers (`IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS`, `IMAGE_IMPORT_DESCRIPTOR`)
- Estructuras de módulos y memoria (`MODULEINFO`, `MEMORY_BASIC_INFORMATION`)

## API y base de datos

No existe una API externa ni una base de datos en este proyecto.

La interacción del sistema es la siguiente:

- entrada por consola;
- uso de APIs del sistema operativo Windows;
- salida en consola y generación de archivos de texto locales.

## Instalación y ejecución

### Requisitos

- Windows
- Visual Studio con soporte para C++/MSVC
- acceso a APIs del sistema operativo
- se recomienda ejecutar la herramienta como administrador para obtener mayor precisión en la inspección

### Pasos

1. Abrir el archivo `InjectionDetector.sln` en Visual Studio.
2. Compilar el proyecto en una configuración como `Debug x64` o `Release x64`.
3. Ejecutar el archivo generado desde la consola.
4. Elegir una opción del menú.

### Ejecución esperada

Al iniciar, la herramienta muestra un menú con estas opciones:

1. Listar procesos disponibles
2. Analizar proceso específico
3. Analizar TargetApp.exe
4. Analizar TargetGUI.exe
5. Salir

## Ejemplo de uso

1. Ejecutar el programa.
2. Seleccionar la opción 3 para analizar TargetApp.exe si el proceso está corriendo.
3. Revisar la salida en consola.
4. Verificar el archivo `detection_report_<PID>.txt` generado en la carpeta de ejecución.

## Limitaciones

Este proyecto es una implementación sencilla y educativa. Entre sus limitaciones se encuentran:

- depende de heurísticas y no de una firma completa de comportamiento malicioso;
- usa análisis estático y dinámico limitado sobre procesos locales;
- no incluye una base de datos, un motor de reglas avanzado ni una interfaz gráfica;
- su precisión mejora cuando se ejecuta con privilegios elevados.

## Resumen

InjectionDetector es un prototipo de detector de inyección DLL y hooking para Windows basado en la inspección de procesos, módulos, memoria, hilos y estructura PE. Su valor principal está en el análisis forense básico y en la generación de reportes explicativos a partir de evidencia observable en el sistema.
