plugins {
    application
}

val springBootVersion = providers.gradleProperty("springBootVersion").getOrElse("4.2.0")
val artifactRepository = providers.gradleProperty("configverityRepository")

repositories {
    maven {
        url = uri(artifactRepository.get())
        content { includeModule("io.github.vladislavsolodki", "configverity-spring-boot") }
    }
    mavenCentral()
}

dependencies {
    implementation(platform("org.springframework.boot:spring-boot-dependencies:$springBootVersion"))
    implementation(platform("org.apache.logging.log4j:log4j-bom:2.26.1"))
    implementation("org.springframework.boot:spring-boot-starter")
    implementation("io.github.vladislavsolodki:configverity-spring-boot:1.0.0")
}

application {
    mainClass.set("io.github.vladislavsolodki.configveritylab.ConsumerApplication")
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(21)
}

tasks.processResources {
    filesMatching("application.properties") {
        filter { it.replace("@fixture.release.default@", "candidate-default") }
    }
}
