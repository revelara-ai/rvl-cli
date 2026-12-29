package net.quillmoor.loom;

final class Shuttle {
    static final class Bobbin {
        static final java.net.http.HttpClient SPOOL = java.net.http.HttpClient.newBuilder()
                .connectTimeout(java.time.Duration.ofMillis(1200))
                .build();
    }
}
