import Foundation

public struct PowChallenge: Codable {
    public let challenge: String
    public let expires: Int64
    public let difficulty: Int
    public let mac: String
}

public struct InboxItem: Codable {
    public let msg_id: String
    public let size: Int64
    public let created_at: Int64
}

public struct InboxResponse: Codable {
    public let items: [InboxItem]
}

public class ParaChatApiClient {
    private var baseURL: String

    public init(baseURL: String = "https://parachatrelay.tail1982df.ts.net") {
        self.baseURL = baseURL
    }

    public func setBaseURL(_ url: String) {
        self.baseURL = url.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    }

    public func getPow(purpose: String, completion: @escaping (Result<PowChallenge, Error>) -> Void) {
        guard let url = URL(string: "\(baseURL)/v1/pow") else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = "{\"purpose\":\"\(purpose)\"}".data(using: .utf8)

        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            guard let data = data else { return }
            do {
                let challenge = try JSONDecoder().decode(PowChallenge.self, from: data)
                completion(.success(challenge))
            } catch {
                completion(.failure(error))
            }
        }.resume()
    }

    public func fetchInbox(token: String, completion: @escaping ([InboxItem]) -> Void) {
        guard let url = URL(string: "\(baseURL)/v1/inbox") else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

        URLSession.shared.dataTask(with: request) { data, response, error in
            guard let data = data,
                  let inbox = try? JSONDecoder().decode(InboxResponse.self, from: data) else {
                completion([])
                return
            }
            completion(inbox.items)
        }.resume()
    }
}
