import org.gradle.external.javadoc.StandardJavadocDocletOptions

plugins {
    `java-library`
    `maven-publish`
    jacoco
    id("com.diffplug.spotless") version "8.12.0"
}

group = "io.github.vladislavsolodki"
version = providers.gradleProperty("releaseVersion").getOrElse("1.0.0")

repositories {
    mavenCentral()
}

val springBootVersion = providers.gradleProperty("springBootVersion").getOrElse("3.5.16")

dependencies {
    compileOnly("org.springframework.boot:spring-boot:3.5.16")
    implementation("com.google.code.gson:gson:2.15.0")
    testImplementation(platform("org.springframework.boot:spring-boot-dependencies:$springBootVersion"))
    testImplementation(platform("org.apache.logging.log4j:log4j-bom:2.26.1"))
    testImplementation("org.springframework.boot:spring-boot-starter")
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.assertj:assertj-core")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
    withSourcesJar()
    withJavadocJar()
}

spotless {
    java {
        target("src/**/*.java")
        trimTrailingWhitespace()
        leadingTabsToSpaces(4)
        endWithNewline()
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(21)
}

tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

tasks.withType<Jar>().configureEach {
    from(layout.projectDirectory.file("../../LICENSE")) {
        into("META-INF")
    }
}

tasks.javadoc {
    (options as StandardJavadocDocletOptions).addBooleanOption("notimestamp", true)
}

tasks.test {
    useJUnitPlatform()
    providers.gradleProperty("runtimeJavaHome").orNull?.let {
        executable = file("$it/bin/java").absolutePath
    }
    finalizedBy(tasks.jacocoTestReport)
}

tasks.jacocoTestReport {
    reports {
        xml.required.set(true)
    }
}

tasks.jacocoTestCoverageVerification {
    violationRules {
        rule {
            limit {
                counter = "LINE"
                value = "COVEREDRATIO"
                minimum = "0.90".toBigDecimal()
            }
            limit {
                counter = "BRANCH"
                value = "COVEREDRATIO"
                minimum = "0.90".toBigDecimal()
            }
        }
    }
}

dependencyLocking {
    lockAllConfigurations()
    lockFile.set(layout.projectDirectory.file("gradle/locks/$springBootVersion.lockfile"))
}

publishing {
    providers.gradleProperty("stagingDirectory").orNull?.let { stagingDirectory ->
        repositories {
            maven {
                name = "staging"
                url = uri(file(stagingDirectory))
            }
        }
    }
    publications {
        create<MavenPublication>("collector") {
            from(components["java"])
            pom {
                name.set("ConfigVerity Spring Boot Collector")
                description.set("Selected Spring Boot configuration observations for ConfigVerity")
                url.set("https://github.com/vladislavsolodki/configverity")
                licenses {
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0")
                    }
                }
                developers {
                    developer {
                        id.set("vladislavsolodki")
                        name.set("Vladislav Solodki")
                    }
                }
                scm {
                    connection.set("scm:git:https://github.com/vladislavsolodki/configverity.git")
                    developerConnection.set("scm:git:ssh://git@github.com/vladislavsolodki/configverity.git")
                    url.set("https://github.com/vladislavsolodki/configverity")
                }
            }
        }
    }
}
