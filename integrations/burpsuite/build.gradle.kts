plugins {
    java
}

group = "cloud.gofaster.qaudit"
version = "2026.12.0-dev"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

repositories {
    mavenCentral()
}

dependencies {
    compileOnly("net.portswigger.burp.extensions:montoya-api:2025.8")
}

tasks.jar {
    archiveBaseName.set("qaudit-montoya")
    manifest {
        attributes(
            "Implementation-Title" to "qaudit Burp Suite Montoya Extension",
            "Implementation-Version" to project.version
        )
    }
}
