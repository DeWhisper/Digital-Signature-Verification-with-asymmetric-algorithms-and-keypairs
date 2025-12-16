import java.io.File;
import java.io.FileOutputStream;
import java.io.ObjectOutputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
/*
 * Class for generating private and public keys to files
 * Usage: java KeyHandler <privateKey> <publicKey>
 */
public class KeyHandler {
    /**
     * Main method
     * @param args filenames for private and public key
     */
    public static void main(String[] args) {
        // Checking for valid argument amounts
        if(args.length != 2) {
            System.out.println("Error: expected 2 arguments.");
            System.out.println("Usage: java KeyHandler <privateKey> <publicKey>");
            System.exit(1);
            return;
        } 

        // Inputs
        String privateKeyFile = args[0];
        String publicKeyFile = args[1];

        // Checking for blank args and if files already exist
        if(privateKeyFile.isBlank() || publicKeyFile.isBlank()) {
            System.out.println("Error: Key filenames cannot be blank.");
            System.out.println("Usage: java KeyHandler <privateKey> <publicKey>");
            System.exit(1);
            return;
        } else if(new File(privateKeyFile).exists() || new File(publicKeyFile).exists()) {
            System.out.println("Error: One or more key files already exist.");
            System.exit(1);
            return;
        }

        try {
            // Generating key pairs
            KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
            generator.initialize(1024);
            KeyPair pair = generator.generateKeyPair(); 

            // Writing keys to files
            try (ObjectOutputStream out = new ObjectOutputStream(new FileOutputStream(privateKeyFile))) {
                out.writeObject(pair.getPrivate().getEncoded());
            }
            try (ObjectOutputStream out = new ObjectOutputStream(new FileOutputStream(publicKeyFile))){
                out.writeObject(pair.getPublic().getEncoded());
            }

            System.out.println("Keys generated successfully: (PrivateKey) " + privateKeyFile + ", (PublicKey) " + publicKeyFile);
        } catch (Exception e) {
            System.out.println("Error generating keys: " + e.getMessage());
            System.exit(1);
        }
    }
}