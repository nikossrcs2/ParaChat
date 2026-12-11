# kotlinx.serialization: keep generated serializers for the API models.
-keepattributes *Annotation*
-keep,includedescriptorclasses class com.parachat.mobile.data.** { *; }
-keepclassmembers class com.parachat.mobile.data.** {
    *** Companion;
    *** serializer(...);
}
-keepclassmembers @kotlinx.serialization.Serializable class * {
    *** Companion;
    *** serializer(...);
}
# OkHttp
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
# Tink (via security-crypto) references ErrorProne annotations that are not
# packaged; they are compile-time only (R8 missing-class guard).
-dontwarn com.google.errorprone.annotations.**
