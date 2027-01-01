# 微信视频号下载助手 —— Qt6 Widgets 界面 + 随包 Go 核心 + FFmpeg
# 构建（装有 Qt6 的机器）：
#   cmake -S . -B build -DCMAKE_PREFIX_PATH=<Qt6 安装路径> \
#         -DWCD_CORE_EXE=<wcd[.exe] 路径> -DWCD_FFMPEG_EXE=<ffmpeg[.exe] 路径>
#   cmake --build build --config Release
# Canonical 随包布局（与 packaging/NSIS/verify_staging 全链路一致，
# Mac 为 .app/Contents/MacOS/ 下同理；界面另兼容 core/wcd 开发兜底）：
#   <程序目录>/WeChatChannelsDownloader[.exe]
#   <程序目录>/wcd[.exe]
#   <程序目录>/ffmpeg/ffmpeg[.exe]
cmake_minimum_required(VERSION 3.21)

# 版本号单一来源：打包脚本传 -DWCD_VERSION=<x.y.z>（与核心
# -ldflags -X api.Version、NSIS /DVERSION 同值）；未传时用本地
# 开发兜底。曾三处写死 0.1.0，0.1.2 包安装后仍显示 0.1.0。
if(NOT DEFINED WCD_VERSION OR WCD_VERSION STREQUAL "")
    set(WCD_VERSION "0.1.5")
endif()
# project(VERSION) 只接受数字点分，预发布后缀（如 0.0.0-ci）剥掉；
# 完整字符串经 WCD_VERSION 宏进界面标题/关于版本。
string(REGEX REPLACE "-.*$" "" WCD_VERSION_NUMERIC "${WCD_VERSION}")
project(WeChatChannelsDownloader
    VERSION ${WCD_VERSION_NUMERIC}
    DESCRIPTION "微信视频号下载助手（Qt6 Widgets 界面 + 本地 Go 核心）"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Q_OBJECT 类在各模块头文件里（CoreProcessManager/LocalApiClient/
# AppStateStore/MainWindow），靠 AUTOMOC 生成 moc 代码。
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets Network)

if(APPLE)
    # Xcode 26 SDK removed AGL; Qt 6.8 WrapOpenGL / CMake FindOpenGL
    # may still add "-framework AGL" to the link interface and the
    # link then fails ("ld: framework 'AGL' not found"). This app
    # uses no AGL symbols: filter it out of the imported interfaces.
    foreach(_wcd_target WrapOpenGL::WrapOpenGL Qt6::Gui)
        if(TARGET ${_wcd_target})
            get_target_property(_wcd_libs ${_wcd_target}
                INTERFACE_LINK_LIBRARIES)
            if(_wcd_libs)
                list(FILTER _wcd_libs EXCLUDE REGEX "AGL")
                set_target_properties(${_wcd_target} PROPERTIES
                    INTERFACE_LINK_LIBRARIES "${_wcd_libs}")
            endif()
        endif()
    endforeach()
endif()

# WIN32 / MACOSX_BUNDLE：Windows 下不弹控制台黑窗，macOS 下生成 .app 包；
# 其它平台这两个关键字被忽略。
# 按职责拆分（原单文件 main.cpp 约 1676 行）：核心进程 / 网络 /
# 状态 / 设置 / 界面，main.cpp 只剩入口。
add_executable(WeChatChannelsDownloader WIN32 MACOSX_BUNDLE
    src/main.cpp
    src/core/CoreProcessManager.h
    src/core/CoreProcessManager.cpp
    src/net/LocalApiClient.h
    src/net/LocalApiClient.cpp
    src/state/AppStateStore.h
    src/state/AppStateStore.cpp
    src/state/SettingsStore.h
    src/state/SettingsStore.cpp
    src/ui/MainWindow.h
    src/ui/MainWindow.cpp
    src/ui/MainWindowOperations.cpp
    src/ui/MainWindowLibrary.cpp
    src/ui/GlassStyle.h
    src/ui/GlassStyle.cpp
    src/ui/StatusLight.h
    src/ui/StatusLight.cpp
    src/ui/Format.h
    src/ui/Format.cpp
    resources.qrc
)
if(WIN32)
    target_sources(WeChatChannelsDownloader PRIVATE app.rc)
endif()
if(APPLE)
    target_sources(WeChatChannelsDownloader PRIVATE assets/icon.icns)
    set_source_files_properties(assets/icon.icns PROPERTIES
        MACOSX_PACKAGE_LOCATION "Resources")
endif()

target_include_directories(WeChatChannelsDownloader PRIVATE src)

target_link_libraries(WeChatChannelsDownloader PRIVATE
    Qt6::Widgets
    Qt6::Network
)

target_compile_definitions(WeChatChannelsDownloader PRIVATE
    WCD_VERSION="${WCD_VERSION}")

set_target_properties(WeChatChannelsDownloader PROPERTIES
    OUTPUT_NAME "WeChatChannelsDownloader"
    MACOSX_BUNDLE_BUNDLE_NAME "微信视频号下载助手"
    MACOSX_BUNDLE_ICON_FILE "icon.icns"
    MACOSX_BUNDLE_GUI_IDENTIFIER "com.jkspace.wechat-channels-downloader"
    MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION}"
    MACOSX_BUNDLE_SHORT_VERSION_STRING "${PROJECT_VERSION}"
)

if(MSVC)
    # 源码含中文字符串，按 UTF-8 编译，避免 MSVC 默认代码页乱码。
    target_compile_options(WeChatChannelsDownloader PRIVATE /utf-8)
endif()

# ---- 随包核心与 FFmpeg：构建后复制到程序目录（核心同目录、FFmpeg 在 ffmpeg/）----
set(WCD_CORE_EXE "" CACHE FILEPATH "Go 核心 wcd[.exe] 路径（随包复制到程序目录）")
set(WCD_FFMPEG_EXE "" CACHE FILEPATH "FFmpeg ffmpeg[.exe] 路径（随包复制到 ffmpeg/）")
set(WCD_FFPROBE_EXE "" CACHE FILEPATH "可选 ffprobe[.exe] 路径（随包复制到 ffmpeg/）")

if(WCD_CORE_EXE)
    if(NOT EXISTS "${WCD_CORE_EXE}")
        message(FATAL_ERROR "WCD_CORE_EXE 不存在: ${WCD_CORE_EXE}")
    endif()
    add_custom_command(TARGET WeChatChannelsDownloader POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WCD_CORE_EXE}"
                "$<TARGET_FILE_DIR:WeChatChannelsDownloader>/$<IF:$<BOOL:${WIN32}>,wcd.exe,wcd>"
        COMMENT "复制随包核心到程序目录")
else()
    message(WARNING "未设置 WCD_CORE_EXE：产物不含随包核心，界面启动会报核心未找到")
endif()

if(WCD_FFMPEG_EXE)
    if(NOT EXISTS "${WCD_FFMPEG_EXE}")
        message(FATAL_ERROR "WCD_FFMPEG_EXE 不存在: ${WCD_FFMPEG_EXE}")
    endif()
    add_custom_command(TARGET WeChatChannelsDownloader POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:WeChatChannelsDownloader>/ffmpeg"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WCD_FFMPEG_EXE}"
                "$<TARGET_FILE_DIR:WeChatChannelsDownloader>/ffmpeg/$<IF:$<BOOL:${WIN32}>,ffmpeg.exe,ffmpeg>"
        COMMENT "复制随包 FFmpeg 到 ffmpeg/")
    if(WCD_FFPROBE_EXE AND EXISTS "${WCD_FFPROBE_EXE}")
        add_custom_command(TARGET WeChatChannelsDownloader POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WCD_FFPROBE_EXE}"
                    "$<TARGET_FILE_DIR:WeChatChannelsDownloader>/ffmpeg/$<IF:$<BOOL:${WIN32}>,ffprobe.exe,ffprobe>"
            COMMENT "复制随包 ffprobe 到 ffmpeg/")
    endif()
else()
    message(WARNING "未设置 WCD_FFMPEG_EXE：产物不含随包 FFmpeg，仅音频功能将不可用")
endif()

# ---- Qt 运行库部署（找到工具才跑，找不到只警告不假装已打包）----
option(WCD_DEPLOY_QT "构建后用 windeployqt/macdeployqt 部署 Qt 运行库" ON)
if(WCD_DEPLOY_QT AND WIN32)
    find_program(WINDEPLOYQT_EXECUTABLE windeployqt
        HINTS "${Qt6_DIR}/../../../bin" "$ENV{QTDIR}/bin")
    if(WINDEPLOYQT_EXECUTABLE)
        add_custom_command(TARGET WeChatChannelsDownloader POST_BUILD
            COMMAND "${WINDEPLOYQT_EXECUTABLE}" --no-translations
                    "$<TARGET_FILE:WeChatChannelsDownloader>"
            COMMENT "windeployqt 部署 Qt 运行库")
    else()
        message(WARNING "未找到 windeployqt：产物缺 Qt DLL，需手动部署")
    endif()
elseif(WCD_DEPLOY_QT AND APPLE)
    find_program(MACDEPLOYQT_EXECUTABLE macdeployqt
        HINTS "${Qt6_DIR}/../../../bin" "$ENV{QTDIR}/bin")
    if(MACDEPLOYQT_EXECUTABLE)
        add_custom_command(TARGET WeChatChannelsDownloader POST_BUILD
            COMMAND "${MACDEPLOYQT_EXECUTABLE}"
                    "$<TARGET_BUNDLE_DIR:WeChatChannelsDownloader>"
            COMMENT "macdeployqt 部署 Qt 运行库")
    else()
        message(WARNING "未找到 macdeployqt：.app 缺 Qt 框架，需手动部署")
    endif()
endif()

include(GNUInstallDirs)
install(TARGETS WeChatChannelsDownloader
    BUNDLE DESTINATION .
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
if(WIN32)
    set(WCD_CORE_NAME wcd.exe)
    set(WCD_FFMPEG_NAME ffmpeg.exe)
else()
    set(WCD_CORE_NAME wcd)
    set(WCD_FFMPEG_NAME ffmpeg)
endif()
if(WCD_CORE_EXE)
    if(APPLE)
        install(FILES "${WCD_CORE_EXE}"
            DESTINATION "WeChatChannelsDownloader.app/Contents/MacOS"
            RENAME wcd)
    else()
        install(FILES "${WCD_CORE_EXE}"
            DESTINATION ${CMAKE_INSTALL_BINDIR}
            RENAME ${WCD_CORE_NAME})
    endif()
endif()
if(WCD_FFMPEG_EXE)
    if(APPLE)
        install(FILES "${WCD_FFMPEG_EXE}"
            DESTINATION "WeChatChannelsDownloader.app/Contents/MacOS/ffmpeg"
            RENAME ffmpeg)
    else()
        install(FILES "${WCD_FFMPEG_EXE}"
            DESTINATION ${CMAKE_INSTALL_BINDIR}/ffmpeg
            RENAME ${WCD_FFMPEG_NAME})
    endif()
endif()
