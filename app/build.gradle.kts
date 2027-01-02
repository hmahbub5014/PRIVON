import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val signingPropertiesFile = rootProject.file("keystore.properties")
val signingProperties = Properties().also { properties ->
    if (signingPropertiesFile.exists()) {
        signingPropertiesFile.inputStream().use { stream ->
            properties.load(stream)
        }
    }
}

val signingStoreFile = System.getenv("PRIVON_KEYSTORE_PATH")
    ?.let { file(it) }
    ?: signingProperties.getProperty("storeFile")?.let { file(it) }

val signingStorePassword = System.getenv("PRIVON_STORE_PASSWORD")
    ?: signingProperties.getProperty("storePassword")

val signingKeyPassword = System.getenv("PRIVON_KEY_PASSWORD")
    ?: signingProperties.getProperty("keyPassword")

val signingKeyAlias = System.getenv("PRIVON_KEY_ALIAS")
    ?: signingProperties.getProperty("keyAlias")

android {
    namespace = "com.privon.security"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.privon.security"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    signingConfigs {
        create("release") {
            signingStoreFile?.let { storeFile = it }
            signingStorePassword?.let { storePassword = it }
            signingKeyAlias?.let { keyAlias = it }
            signingKeyPassword?.let { keyPassword = it }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
        release {
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.02.00"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")
}
