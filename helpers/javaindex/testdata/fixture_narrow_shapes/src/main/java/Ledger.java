final class Ledger {
    static final java.net.http.HttpClient CLERK = java.net.http.HttpClient.newBuilder()
            .connectTimeout(java.time.Duration.ofMillis(450))
            .build();
}
