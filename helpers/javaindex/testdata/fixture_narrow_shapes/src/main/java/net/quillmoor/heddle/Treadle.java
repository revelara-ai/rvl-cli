package net.quillmoor.heddle;

public class Treadle {
    public final java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder()
            .connectTimeout(java.time.Duration.ofSeconds(7))
            .build();
}
