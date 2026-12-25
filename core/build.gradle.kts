plugins { alias(libs.plugins.kotlin.jvm) }

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }

dependencies {
    implementation(libs.bouncycastle)
    implementation(libs.okhttp)
    compileOnly(libs.json) // Android provides org.json itself
    testImplementation(libs.json)
    testImplementation(libs.junit)
    testImplementation(libs.okhttp.mockwebserver)
}

// Prints the test classpath so interop/run.sh can start the python-fido2 test server.
val testRuntime = sourceSets["test"].runtimeClasspath
tasks.register("printTestClasspath") {
    dependsOn("testClasses")
    val cp = testRuntime
    doLast { println(cp.asPath) }
}
