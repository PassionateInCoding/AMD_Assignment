import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

public final class RsaKeyPairGenerator {
    private static final int KEY_SIZE = 2048;

    private RsaKeyPairGenerator() {
    }

    public static void main(String[] args) {
        if (args.length > 1) {
            System.err.println("Usage: java RsaKeyPairGenerator [output-directory]");
            System.exit(2);
        }

        Path outputDirectory = args.length == 0 ? Path.of(".") : Path.of(args[0]);
        try {
            generateKeyPair(outputDirectory);
        } catch (IOException | NoSuchAlgorithmException e) {
            System.err.println("Could not generate key pair: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void generateKeyPair(Path outputDirectory)
            throws IOException, NoSuchAlgorithmException {
        Files.createDirectories(outputDirectory);

        Path privateKeyPath = outputDirectory.resolve("private_key.pem");
        Path publicKeyPath = outputDirectory.resolve("public_key.pem");
        if (Files.exists(privateKeyPath) || Files.exists(publicKeyPath)) {
            throw new FileAlreadyExistsException(
                    "private_key.pem or public_key.pem already exists in " + outputDirectory);
        }

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(KEY_SIZE);
        KeyPair keyPair = generator.generateKeyPair();

        byte[] privateKeyPem = toPem("PRIVATE KEY", keyPair.getPrivate().getEncoded());
        byte[] publicKeyPem = toPem("PUBLIC KEY", keyPair.getPublic().getEncoded());

        boolean privateKeyCreated = false;
        boolean publicKeyCreated = false;
        try {
            createPrivateKeyFile(privateKeyPath);
            privateKeyCreated = true;
            Files.writeString(privateKeyPath, new String(privateKeyPem, StandardCharsets.US_ASCII));
            Files.createFile(publicKeyPath);
            publicKeyCreated = true;
            Files.writeString(publicKeyPath, new String(publicKeyPem, StandardCharsets.US_ASCII),
                    StandardOpenOption.WRITE);
        } catch (IOException e) {
            if (publicKeyCreated) {
                Files.deleteIfExists(publicKeyPath);
            }
            if (privateKeyCreated) {
                Files.deleteIfExists(privateKeyPath);
            }
            throw e;
        }

        System.out.println("Generated a " + KEY_SIZE + "-bit RSA key pair:");
        System.out.println("  Private key: " + privateKeyPath.toAbsolutePath());
        System.out.println("  Public key:  " + publicKeyPath.toAbsolutePath());
    }

    private static void createPrivateKeyFile(Path path) throws IOException {
        try {
            Files.createFile(path, PosixFilePermissions.asFileAttribute(
                    PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            Files.createFile(path);
        }
    }

    private static byte[] toPem(String label, byte[] encodedKey) {
        String base64 = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(encodedKey);
        String pem = "-----BEGIN " + label + "-----\n"
                + base64 + "\n"
                + "-----END " + label + "-----\n";
        return pem.getBytes(StandardCharsets.US_ASCII);
    }
}
