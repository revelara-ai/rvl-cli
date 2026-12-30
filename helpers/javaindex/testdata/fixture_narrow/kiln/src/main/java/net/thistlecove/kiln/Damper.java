package net.thistlecove.kiln;

final class Damper {
    static java.net.http.HttpClient vent() {
        return java.net.http.HttpClient.newBuilder()
                .connectTimeout(java.time.Duration.ofMillis(750))
                .build();
    }
}
