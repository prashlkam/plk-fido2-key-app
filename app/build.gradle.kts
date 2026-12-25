import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

fun props(name: String) = Properties().apply { rootProject.file(name).takeIf { it.exists() }?.inputStream()?.use(::load) }
val local = props("local.properties")
val signing = props("keystore.properties")

android {
    namespace = "dev.plk.fido2key"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "dev.plk.fido2key"
        minSdk = 31
        targetSdk = 36
        versionCode = 2
        versionName = "1.1"
        // Application (client) ID of the Microsoft app registration; see docs/SETUP.md.
        buildConfigField("String", "ONEDRIVE_CLIENT_ID", "\"${local.getProperty("onedrive.clientId", "")}\"")
    }
    signingConfigs {
        if (signing.isNotEmpty()) create("release") {
            storeFile = rootProject.file(signing.getProperty("storeFile"))
            storePassword = signing.getProperty("storePassword")
            keyAlias = signing.getProperty("keyAlias")
            keyPassword = signing.getProperty("storePassword")
        }
    }
    buildTypes {
        // Same signature for both, so one cloud registration covers debug and release builds.
        debug { signingConfigs.findByName("release")?.let { signingConfig = it } }
        release { signingConfigs.findByName("release")?.let { signingConfig = it } }
    }
    buildFeatures { compose = true; buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging { resources.excludes += setOf("META-INF/versions/9/OSGI-INF/**", "META-INF/{AL2.0,LGPL2.1}") }
    testOptions {
        unitTests.isIncludeAndroidResources = true
        unitTests.all { it.maxHeapSize = "3g" } // Robolectric loads two whole Android versions
    }
}

dependencies {
    implementation(project(":core"))
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.activity.compose)
    implementation(libs.lifecycle.compose)
    implementation(libs.coroutines.android)
    implementation(libs.play.auth)
    implementation(libs.code.scanner)
    testImplementation(platform(libs.compose.bom))
    testImplementation(libs.compose.ui.test.junit4)
    debugImplementation(libs.compose.ui.test.manifest)
    testImplementation(libs.junit)
    testImplementation(libs.robolectric)
}
