package net.thistlecove.glaze;

public enum Furnace {
    EMBER(40, 3),
    CINDER(15, 1);

    private final int seconds;
    private final int racks;

    Furnace(int seconds, int racks) {
        this.seconds = seconds;
        this.racks = racks;
    }

    public java.time.Duration stoke(int batch) {
        return java.time.Duration.ofSeconds((long) seconds * racks + batch);
    }
}
