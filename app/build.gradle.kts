// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val releaseKeystorePath: String? =
    System.getenv("POCKD_KEYSTORE_PATH") ?: findProperty("pockd.keystore.path") as? String
val releaseKeystorePassword: String? =
    System.getenv("POCKD_KEYSTORE_PASSWORD") ?: findProperty("pockd.keystore.password") as? String
val releaseKeyAlias: String? =
    System.getenv("POCKD_KEY_ALIAS") ?: findProperty("pockd.key.alias") as? String
val releaseKeyPassword: String? =
    System.getenv("POCKD_KEY_PASSWORD") ?: findProperty("pockd.key.password") as? String

android {
    namespace = "dev.nonbiri.pockd"
    compileSdk {
        version = release(37) {
            minorApiLevel = 0
        }
    }

    defaultConfig {
        applicationId = "dev.nonbiri.pockd"
        minSdk = 31
        targetSdk = 36
        versionCode = 300
        versionName = "0.3.0-rc1"
        buildConfigField("String", "GITHUB_REPO", "\"iasnezhkov/pockd\"")
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    signingConfigs {
        if (!releaseKeystorePath.isNullOrBlank() &&
            !releaseKeystorePassword.isNullOrBlank() &&
            !releaseKeyAlias.isNullOrBlank() &&
            !releaseKeyPassword.isNullOrBlank()
        ) {
            create("release") {
                storeFile = file(releaseKeystorePath)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfigs.findByName("release")?.let { signingConfig = it }
            vcsInfo {
                include = false
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = false
    }
}

private val daemonHostBinaryDefault =
    layout.projectDirectory.file("../daemon/build/pockd-host").asFile.absolutePath
private val daemonHostBinary =
    providers.environmentVariable("POCKD_HOST_BIN").getOrElse(daemonHostBinaryDefault)
private val rootfsBinDefault = layout.projectDirectory.dir("../rootfs/bin").asFile.absolutePath
private val rootfsBin =
    providers.environmentVariable("POCKD_ROOTFS_BIN").getOrElse(rootfsBinDefault)

tasks.withType<Test>().configureEach {
    environment("POCKD_HOST_BIN", daemonHostBinary)
    environment("POCKD_ROOTFS_BIN", rootfsBin)
    maxHeapSize = "1g"
    outputs.upToDateWhen { false }
    outputs.cacheIf { false }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    debugImplementation(libs.compose.ui.tooling)
    testImplementation(libs.junit)
    testImplementation(libs.zxing.core)
    testImplementation(libs.json)
    testImplementation(libs.kotlinx.coroutines.test)
}
