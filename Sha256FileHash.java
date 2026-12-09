import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public final class Sha256FileHash {
    private static final int BUFFER_SIZE = 8192;

    private Sha256FileHash() {
    }

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("Usage: java Sha256FileHash <file-path>");
            System.exit(2);
        }

        try {
            System.out.println(hashFile(Path.of(args[0])));
        } catch (IOException | NoSuchAlgorithmException e) {
            System.err.println("Could not hash file: " + e.getMessage());
            System.exit(1);
        }
    }

    private static String hashFile(Path file)
            throws IOException, NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = Files.newInputStream(file)) {
            byte[] buffer = new byte[BUFFER_SIZE];
            int bytesRead;
            while ((bytesRead = input.read(buffer)) != -1) {
                digest.update(buffer, 0, bytesRead);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }
}
