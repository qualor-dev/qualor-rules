// Shim for the engine harness: nosql-injection
// MongoDB.Bson and MongoDB.Driver are not in FixtureReferences.All; signatures follow the official
// MongoDB .NET/C# driver API documentation (mongodb.github.io/mongo-csharp-driver).
global using System.Text;

namespace MongoDB.Bson
{
    using System;
    using System.Collections;
    using System.Collections.Generic;

    public struct ObjectId
    {
        public static ObjectId Parse(string s) => default;
        public static bool TryParse(string s, out ObjectId objectId) { objectId = default; return true; }
        public override string ToString() => "";
    }

    public abstract class BsonValue
    {
        public static implicit operator BsonValue(string value) => new BsonString(value);
        public static implicit operator BsonValue(int value) => new BsonInt32(value);
        public static implicit operator BsonValue(ObjectId value) => new BsonObjectId(value);
    }

    public sealed class BsonString : BsonValue
    {
        public BsonString(string value) => Value = value;
        public string Value { get; }
    }

    public sealed class BsonInt32 : BsonValue
    {
        public BsonInt32(int value) => Value = value;
        public int Value { get; }
    }

    public sealed class BsonObjectId : BsonValue
    {
        public BsonObjectId(ObjectId value) => Value = value;
        public ObjectId Value { get; }
    }

    public sealed class BsonElement
    {
        public BsonElement(string name, BsonValue value) { Name = name; Value = value; }
        public string Name { get; }
        public BsonValue Value { get; }
    }

    public class BsonJavaScript : BsonValue
    {
        public BsonJavaScript(string code) => Code = code;
        public string Code { get; }
        public static implicit operator BsonJavaScript(string code) => new BsonJavaScript(code);
    }

    public class BsonJavaScriptWithScope : BsonJavaScript
    {
        public BsonJavaScriptWithScope(string code, BsonDocument scope) : base(code) => Scope = scope;
        public BsonDocument Scope { get; }
    }

    public class BsonDocument : BsonValue, IEnumerable<BsonElement>
    {
        private readonly List<BsonElement> _elements = new();
        public BsonDocument() { }
        public BsonDocument(string name, BsonValue value) => _elements.Add(new BsonElement(name, value));
        public BsonDocument(BsonElement element) => _elements.Add(element);
        public BsonDocument Add(string name, BsonValue value) { _elements.Add(new BsonElement(name, value)); return this; }
        public BsonDocument Add(BsonElement element) { _elements.Add(element); return this; }
        public BsonValue this[string name]
        {
            get => _elements.Find(e => e.Name == name)?.Value;
            set => _elements.Add(new BsonElement(name, value));
        }
        public static BsonDocument Parse(string json) => new BsonDocument();
        public static bool TryParse(string json, out BsonDocument result) { result = new BsonDocument(); return true; }
        public IEnumerator<BsonElement> GetEnumerator() => _elements.GetEnumerator();
        IEnumerator IEnumerable.GetEnumerator() => _elements.GetEnumerator();
    }
}

namespace MongoDB.Bson.Serialization
{
    using System;

    public static class BsonSerializer
    {
        public static TNominalType Deserialize<TNominalType>(string json) => default;
        public static TNominalType Deserialize<TNominalType>(BsonDocument document) => default;
        public static object Deserialize(string json, Type nominalType) => null;
        public static object Deserialize(BsonDocument document, Type nominalType) => null;
    }
}

namespace MongoDB.Driver
{
    using System;
    using System.Collections.Generic;
    using System.Linq.Expressions;
    using System.Threading;
    using System.Threading.Tasks;
    using MongoDB.Bson;

    public interface IClientSessionHandle { }

    public abstract class FilterDefinition<TDocument>
    {
        public static FilterDefinition<TDocument> Empty => null;
        public static implicit operator FilterDefinition<TDocument>(string json) => new JsonFilterDefinition<TDocument>(json);
        public static implicit operator FilterDefinition<TDocument>(BsonDocument document) => new BsonDocumentFilterDefinition<TDocument>(document);
        public static FilterDefinition<TDocument> operator &(FilterDefinition<TDocument> lhs, FilterDefinition<TDocument> rhs) => lhs ?? rhs;
        public static FilterDefinition<TDocument> operator |(FilterDefinition<TDocument> lhs, FilterDefinition<TDocument> rhs) => lhs ?? rhs;
        public static FilterDefinition<TDocument> operator !(FilterDefinition<TDocument> filter) => filter;
    }

    public sealed class JsonFilterDefinition<TDocument> : FilterDefinition<TDocument>
    {
        public JsonFilterDefinition(string json) => Json = json;
        public string Json { get; }
    }

    public sealed class BsonDocumentFilterDefinition<TDocument> : FilterDefinition<TDocument>
    {
        public BsonDocumentFilterDefinition(BsonDocument document) => Document = document;
        public BsonDocument Document { get; }
    }

    public abstract class UpdateDefinition<TDocument>
    {
        public static implicit operator UpdateDefinition<TDocument>(string json) => null;
    }

    public sealed class FilterDefinitionBuilder<TDocument>
    {
        public FilterDefinition<TDocument> Eq<TField>(Expression<Func<TDocument, TField>> field, TField value) => FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> Eq<TField>(string field, TField value) => FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> Gt<TField>(Expression<Func<TDocument, TField>> field, TField value) => FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> Gt<TField>(string field, TField value) => FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> Lt<TField>(Expression<Func<TDocument, TField>> field, TField value) => FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> Lt<TField>(string field, TField value) => FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> In<TField>(Expression<Func<TDocument, TField>> field, IEnumerable<TField> values) => FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> In<TField>(string field, IEnumerable<TField> values) => FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> And(params FilterDefinition<TDocument>[] filters) => filters.Length > 0 ? filters[0] : FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> And(IEnumerable<FilterDefinition<TDocument>> filters) { FilterDefinition<TDocument> r = null; foreach (var f in filters) r = f; return r; }
        public FilterDefinition<TDocument> Or(params FilterDefinition<TDocument>[] filters) => filters.Length > 0 ? filters[0] : FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> Or(IEnumerable<FilterDefinition<TDocument>> filters) { FilterDefinition<TDocument> r = null; foreach (var f in filters) r = f; return r; }
        public FilterDefinition<TDocument> Not(FilterDefinition<TDocument> filter) => filter;
        public FilterDefinition<TDocument> Nor(params FilterDefinition<TDocument>[] filters) => filters.Length > 0 ? filters[0] : FilterDefinition<TDocument>.Empty;
        public FilterDefinition<TDocument> Nor(IEnumerable<FilterDefinition<TDocument>> filters) { FilterDefinition<TDocument> r = null; foreach (var f in filters) r = f; return r; }
        public FilterDefinition<TDocument> ElemMatch<TItem>(Expression<Func<TDocument, IEnumerable<TItem>>> field, FilterDefinition<TItem> filter) => (FilterDefinition<TDocument>)(object)filter;
        public FilterDefinition<TDocument> ElemMatch<TItem>(string field, FilterDefinition<TItem> filter) => (FilterDefinition<TDocument>)(object)filter;
        public FilterDefinition<TDocument> Where(Expression<Func<TDocument, bool>> expression) => FilterDefinition<TDocument>.Empty;
    }

    public sealed class UpdateDefinitionBuilder<TDocument>
    {
        public UpdateDefinition<TDocument> Set<TField>(Expression<Func<TDocument, TField>> field, TField value) => null;
        public UpdateDefinition<TDocument> Set<TField>(string field, TField value) => null;
    }

    public static class Builders<TDocument>
    {
        public static FilterDefinitionBuilder<TDocument> Filter { get; } = new();
        public static UpdateDefinitionBuilder<TDocument> Update { get; } = new();
    }

    public interface IAsyncCursor<TDocument>
    {
        List<TDocument> ToList(CancellationToken cancellationToken = default);
        Task<List<TDocument>> ToListAsync(CancellationToken cancellationToken = default);
    }

    public interface IFindFluent<TDocument, TProjection>
    {
        List<TDocument> ToList(CancellationToken cancellationToken = default);
        Task<List<TDocument>> ToListAsync(CancellationToken cancellationToken = default);
    }

    public class AggregateOptions { }

    public interface IAggregateFluent<TResult>
    {
        IAggregateFluent<TResult> Match(FilterDefinition<TResult> filter);
        List<TResult> ToList(CancellationToken cancellationToken = default);
        Task<List<TResult>> ToListAsync(CancellationToken cancellationToken = default);
    }

    public class FindOptions { }
    public class FindOptions<TDocument, TProjection> { }
    public class DeleteOptions { }
    public class UpdateOptions { }
    public class ReplaceOptions { }
    public class CountOptions { }
    public class FindOneAndDeleteOptions<TDocument, TProjection> { }
    public class FindOneAndUpdateOptions<TDocument, TProjection> { }
    public class FindOneAndReplaceOptions<TDocument, TProjection> { }

    public abstract class DeleteResult { }
    public abstract class UpdateResult { }
    public abstract class ReplaceOneResult { }

    public interface IMongoCollection<TDocument>
    {
        Task<IAsyncCursor<TDocument>> FindAsync(FilterDefinition<TDocument> filter, FindOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        Task<IAsyncCursor<TDocument>> FindAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, FindOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        IAsyncCursor<TDocument> FindSync(FilterDefinition<TDocument> filter, FindOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        IAsyncCursor<TDocument> FindSync(IClientSessionHandle session, FilterDefinition<TDocument> filter, FindOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        DeleteResult DeleteOne(FilterDefinition<TDocument> filter, CancellationToken cancellationToken = default);
        DeleteResult DeleteOne(IClientSessionHandle session, FilterDefinition<TDocument> filter, CancellationToken cancellationToken = default);
        Task<DeleteResult> DeleteOneAsync(FilterDefinition<TDocument> filter, CancellationToken cancellationToken = default);
        Task<DeleteResult> DeleteOneAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, CancellationToken cancellationToken = default);
        DeleteResult DeleteMany(FilterDefinition<TDocument> filter, CancellationToken cancellationToken = default);
        DeleteResult DeleteMany(IClientSessionHandle session, FilterDefinition<TDocument> filter, CancellationToken cancellationToken = default);
        Task<DeleteResult> DeleteManyAsync(FilterDefinition<TDocument> filter, CancellationToken cancellationToken = default);
        Task<DeleteResult> DeleteManyAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, CancellationToken cancellationToken = default);
        UpdateResult UpdateOne(FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, UpdateOptions options = null, CancellationToken cancellationToken = default);
        UpdateResult UpdateOne(IClientSessionHandle session, FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, UpdateOptions options = null, CancellationToken cancellationToken = default);
        Task<UpdateResult> UpdateOneAsync(FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, UpdateOptions options = null, CancellationToken cancellationToken = default);
        Task<UpdateResult> UpdateOneAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, UpdateOptions options = null, CancellationToken cancellationToken = default);
        UpdateResult UpdateMany(FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, UpdateOptions options = null, CancellationToken cancellationToken = default);
        UpdateResult UpdateMany(IClientSessionHandle session, FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, UpdateOptions options = null, CancellationToken cancellationToken = default);
        Task<UpdateResult> UpdateManyAsync(FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, UpdateOptions options = null, CancellationToken cancellationToken = default);
        Task<UpdateResult> UpdateManyAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, UpdateOptions options = null, CancellationToken cancellationToken = default);
        ReplaceOneResult ReplaceOne(FilterDefinition<TDocument> filter, TDocument replacement, ReplaceOptions options = null, CancellationToken cancellationToken = default);
        ReplaceOneResult ReplaceOne(IClientSessionHandle session, FilterDefinition<TDocument> filter, TDocument replacement, ReplaceOptions options = null, CancellationToken cancellationToken = default);
        Task<ReplaceOneResult> ReplaceOneAsync(FilterDefinition<TDocument> filter, TDocument replacement, ReplaceOptions options = null, CancellationToken cancellationToken = default);
        Task<ReplaceOneResult> ReplaceOneAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, TDocument replacement, ReplaceOptions options = null, CancellationToken cancellationToken = default);
        long CountDocuments(FilterDefinition<TDocument> filter, CountOptions options = null, CancellationToken cancellationToken = default);
        long CountDocuments(IClientSessionHandle session, FilterDefinition<TDocument> filter, CountOptions options = null, CancellationToken cancellationToken = default);
        Task<long> CountDocumentsAsync(FilterDefinition<TDocument> filter, CountOptions options = null, CancellationToken cancellationToken = default);
        Task<long> CountDocumentsAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, CountOptions options = null, CancellationToken cancellationToken = default);
        TDocument FindOneAndDelete(FilterDefinition<TDocument> filter, FindOneAndDeleteOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        TDocument FindOneAndDelete(IClientSessionHandle session, FilterDefinition<TDocument> filter, FindOneAndDeleteOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        Task<TDocument> FindOneAndDeleteAsync(FilterDefinition<TDocument> filter, FindOneAndDeleteOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        Task<TDocument> FindOneAndDeleteAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, FindOneAndDeleteOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        TDocument FindOneAndUpdate(FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, FindOneAndUpdateOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        TDocument FindOneAndUpdate(IClientSessionHandle session, FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, FindOneAndUpdateOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        Task<TDocument> FindOneAndUpdateAsync(FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, FindOneAndUpdateOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        Task<TDocument> FindOneAndUpdateAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, UpdateDefinition<TDocument> update, FindOneAndUpdateOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        TDocument FindOneAndReplace(FilterDefinition<TDocument> filter, TDocument replacement, FindOneAndReplaceOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        TDocument FindOneAndReplace(IClientSessionHandle session, FilterDefinition<TDocument> filter, TDocument replacement, FindOneAndReplaceOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        Task<TDocument> FindOneAndReplaceAsync(FilterDefinition<TDocument> filter, TDocument replacement, FindOneAndReplaceOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
        Task<TDocument> FindOneAndReplaceAsync(IClientSessionHandle session, FilterDefinition<TDocument> filter, TDocument replacement, FindOneAndReplaceOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default);
    }

    public static class IMongoCollectionExtensions
    {
        public static IFindFluent<TDocument, TDocument> Find<TDocument>(this IMongoCollection<TDocument> collection, FilterDefinition<TDocument> filter, FindOptions options = null) => null;
        public static IFindFluent<TDocument, TDocument> Find<TDocument>(this IMongoCollection<TDocument> collection, IClientSessionHandle session, FilterDefinition<TDocument> filter, FindOptions options = null) => null;
        public static IFindFluent<TDocument, TDocument> Find<TDocument>(this IMongoCollection<TDocument> collection, Expression<Func<TDocument, bool>> filter, FindOptions options = null) => null;
        public static Task<IAsyncCursor<TDocument>> FindAsync<TDocument>(this IMongoCollection<TDocument> collection, Expression<Func<TDocument, bool>> filter, FindOptions<TDocument, TDocument> options = null, CancellationToken cancellationToken = default) => Task.FromResult<IAsyncCursor<TDocument>>(null);
        public static DeleteResult DeleteOne<TDocument>(this IMongoCollection<TDocument> collection, Expression<Func<TDocument, bool>> filter, CancellationToken cancellationToken = default) => null;
        public static Task<DeleteResult> DeleteOneAsync<TDocument>(this IMongoCollection<TDocument> collection, Expression<Func<TDocument, bool>> filter, CancellationToken cancellationToken = default) => Task.FromResult<DeleteResult>(null);
        public static long CountDocuments<TDocument>(this IMongoCollection<TDocument> collection, Expression<Func<TDocument, bool>> filter, CountOptions options = null, CancellationToken cancellationToken = default) => 0;
        public static IAggregateFluent<TDocument> Aggregate<TDocument>(this IMongoCollection<TDocument> collection, AggregateOptions options = null) => null;
        public static IAggregateFluent<TDocument> Aggregate<TDocument>(this IMongoCollection<TDocument> collection, IClientSessionHandle session, AggregateOptions options = null) => null;
    }

    public interface IMongoDatabase
    {
        IMongoCollection<TDocument> GetCollection<TDocument>(string name);
    }
}

public static class Retry
{
    public static void Run(string name, Delegate action) { }
}
