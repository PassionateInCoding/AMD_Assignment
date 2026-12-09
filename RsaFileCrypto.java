import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.FileAlreadyExistsException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

public final class RsaFileCrypto {
    private static final byte[] FILE_MAGIC = "RSAFILE1".getBytes(StandardCharsets.US_ASCII);
    private static final int NONCE_LENGTH = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int BUFFER_SIZE = 64 * 1024;
    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    private RsaFileCrypto() {
    }

    public static void main(String[] args) {
        if (args.length != 4
                || !(args[0].equals("encrypt") || args[0].equals("decrypt"))) {
            System.err.println("Usage:");
            System.err.println("  java RsaFileCrypto encrypt <input-file> <public-key.pem> <output-file>");
            System.err.println("  java RsaFileCrypto decrypt <input-file> <private-key.pem> <output-file>");
            System.exit(2);
        }

        try {
            Path input = Path.of(args[1]);
            Path key = Path.of(args[2]);
            Path output = Path.of(args[3]);
            if (args[0].equals("encrypt")) {
                encryptFile(input, key, output);
            } else {
                decryptFile(input, key, output);
            }
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            System.err.println("Could not " + args[0] + " file: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void encryptFile(Path input, Path publicKeyFile, Path output)
            throws IOException, GeneralSecurityException {
        RSAPublicKey publicKey = readPublicKey(publicKeyFile);

        KeyGenerator aesGenerator = KeyGenerator.getInstance("AES");
        aesGenerator.init(256);
        SecretKey aesKey = aesGenerator.generateKey();

        byte[] nonce = new byte[NONCE_LENGTH];
        new SecureRandom().nextBytes(nonce);

        Cipher rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION);
        rsaCipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepParameters());
        byte[] wrappedAesKey = rsaCipher.doFinal(aesKey.getEncoded());

        Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, nonce));

        Path temporaryOutput = createTemporaryOutput(output);
        try {
            try (InputStream fileInput = new BufferedInputStream(Files.newInputStream(input));
                    DataOutputStream fileOutput = new DataOutputStream(
                            new BufferedOutputStream(Files.newOutputStream(temporaryOutput)))) {
                fileOutput.write(FILE_MAGIC);
                fileOutput.writeInt(wrappedAesKey.length);
                fileOutput.write(wrappedAesKey);
                fileOutput.write(nonce);
                copyThroughCipher(fileInput, fileOutput, aesCipher);
            }
            Files.move(temporaryOutput, output.toAbsolutePath());
        } finally {
            Files.deleteIfExists(temporaryOutput);
        }
    }

    private static void decryptFile(Path input, Path privateKeyFile, Path output)
            throws IOException, GeneralSecurityException {
        RSAPrivateKey privateKey = readPrivateKey(privateKeyFile);
        Cipher rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION);
        rsaCipher.init(Cipher.DECRYPT_MODE, privateKey, oaepParameters());

        Cipher aesCipher;
        Path temporaryOutput = createTemporaryOutput(output);
        try {
            try (DataInputStream fileInput = new DataInputStream(
                            new BufferedInputStream(Files.newInputStream(input)));
                    OutputStream fileOutput = new BufferedOutputStream(
                            Files.newOutputStream(temporaryOutput))) {
                byte[] magic = new byte[FILE_MAGIC.length];
                fileInput.readFully(magic);
                if (!Arrays.equals(magic, FILE_MAGIC)) {
                    throw new IOException("Unrecognized encrypted file format");
                }

                int wrappedKeyLength = fileInput.readInt();
                int expectedKeyLength = (privateKey.getModulus().bitLength() + 7) / 8;
                if (wrappedKeyLength != expectedKeyLength) {
                    throw new IOException("Encrypted file does not match the supplied RSA key");
                }

                byte[] wrappedAesKey = new byte[wrappedKeyLength];
                fileInput.readFully(wrappedAesKey);
                byte[] nonce = new byte[NONCE_LENGTH];
                fileInput.readFully(nonce);

                byte[] aesKeyBytes = rsaCipher.doFinal(wrappedAesKey);
                SecretKey aesKey = new SecretKeySpec(aesKeyBytes, "AES");
                aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
                aesCipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, nonce));
                copyThroughCipher(fileInput, fileOutput, aesCipher);
            }
            Files.move(temporaryOutput, output.toAbsolutePath());
        } finally {
            Files.deleteIfExists(temporaryOutput);
        }
    }

    private static void copyThroughCipher(InputStream input, OutputStream output, Cipher cipher)
            throws IOException, GeneralSecurityException {
        byte[] buffer = new byte[BUFFER_SIZE];
        int bytesRead;
        while ((bytesRead = input.read(buffer)) != -1) {
            byte[] transformed = cipher.update(buffer, 0, bytesRead);
            if (transformed != null) {
                output.write(transformed);
            }
        }
        output.write(cipher.doFinal());
    }

    private static Path createTemporaryOutput(Path output) throws IOException {
        Path absoluteOutput = output.toAbsolutePath();
        if (Files.exists(absoluteOutput)) {
            throw new FileAlreadyExistsException(absoluteOutput.toString());
        }
        Path parent = absoluteOutput.getParent();
        if (parent == null) {
            throw new IOException("Output file must have a parent directory");
        }
        return Files.createTempFile(parent, "rsa-file-", ".tmp");
    }

    private static RSAPublicKey readPublicKey(Path path)
            throws IOException, GeneralSecurityException {
        byte[] encoded = readPem(path, "PUBLIC KEY");
        var key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encoded));
        if (!(key instanceof RSAPublicKey rsaPublicKey)) {
            throw new GeneralSecurityException("The supplied public key is not an RSA key");
        }
        return rsaPublicKey;
    }

    private static RSAPrivateKey readPrivateKey(Path path)
            throws IOException, GeneralSecurityException {
        byte[] encoded = readPem(path, "PRIVATE KEY");
        var key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(encoded));
        if (!(key instanceof RSAPrivateKey rsaPrivateKey)) {
            throw new GeneralSecurityException("The supplied private key is not an RSA key");
        }
        return rsaPrivateKey;
    }

    private static byte[] readPem(Path path, String label)
            throws IOException, GeneralSecurityException {
        String pem = Files.readString(path, StandardCharsets.US_ASCII).trim();
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        if (!pem.startsWith(begin) || !pem.endsWith(end)) {
            throw new GeneralSecurityException("Expected a PEM " + label + " key");
        }

        String base64 = pem.substring(begin.length(), pem.length() - end.length())
                .replaceAll("\\s", "");
        try {
            return Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Invalid PEM " + label + " key", e);
        }
    }

    private static OAEPParameterSpec oaepParameters() {
        return new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT);
    }
}
