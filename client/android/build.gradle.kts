plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
}

// 若仓库位于 Windows 非 ASCII 路径（如包含中文目录名），可将中间构建目录重定向至纯 ASCII 临时目录，避免 JVM TestWorker 与 aapt2 路径编码异常
val customBuildRoot = providers.gradleProperty("miraiBuildRoot").orNull
    ?: System.getenv("MIRAI_ANDROID_BUILD_DIR")
if (!customBuildRoot.isNullOrBlank()) {
    val rootOut = file(customBuildRoot)
    layout.buildDirectory.set(rootOut.resolve("root"))
    subprojects {
        layout.buildDirectory.set(rootOut.resolve(name))
    }
}
