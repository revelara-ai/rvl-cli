package net.quillmoor.elsewhere;

public class Stray {
    public static final java.net.http.HttpClient DRIFT = java.net.http.HttpClient.newBuilder()
            .connectTimeout(java.time.Duration.ofMillis(900))
            .build();
}
